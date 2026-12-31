/**
 * Azure / Azure DevOps / Microsoft 365 障害監視ジョブ（10分おき実行）。
 *
 * 処理フロー:
 * 1. 各クラウドコレクターから障害情報を収集（Graph API は設定時のみ自動追加）
 * 2. D1 の `content_hash` で変更がない既存インシデントを除外
 * 3. 新規・更新インシデントを Gemini API で対象判定・ステータス評価・日本語要約
 * 4. 対象かつ「未通知またはステータス変化あり」の場合のみ即時通知（初回から RESOLVED の古い障害は除外）
 * 5. Azure DevOps が healthy へ復帰した場合は未復旧レコードを自動復旧通知
 * 6. エラー（FAILED / PARTIAL_ERROR / 想定外例外）が発生した場合は毎回即座にシステムエラー通知を発報
 */
import { GeminiAnalyzer } from '../analyzer/gemini';
import { AzureDevOpsCollector } from '../collectors/azure-devops';
import { AzureStatusCollector } from '../collectors/azure-status';
import { M365GraphCollector } from '../collectors/m365-graph';
import { M365PublicCollector } from '../collectors/m365-public';
import type { Collector } from '../collectors/types';
import { JOB_LIMITS } from '../config/constants';
import {
  AlertRepository,
  CollectorStateRepository,
  JobRunRepository,
} from '../db/repository';
import { createNotifier, markErrorAsNotified, notifyJobErrorSafely } from '../notifiers';
import type { AlertNotification } from '../notifiers/notifier';
import type {
  AlertCategory,
  Env,
  JobExecutionSummary,
  NotificationStatus,
  RawCollectedItem,
} from '../types';
import { sha256Hex } from '../utils/hash';

/** ユニットテスト時に依存コンポーネントを差し替えるためのオプション */
export interface CloudOutageJobDeps {
  collectors?: Collector[];
  analyzer?: GeminiAnalyzer;
  fetchFn?: typeof fetch;
}

/** D1 に JSON 文字列として保存された文字列配列を安全に復元する */
function safeJsonArray(jsonStr: string | null | undefined): string[] {
  if (!jsonStr) return [];
  try {
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

/**
 * クラウド障害監視ジョブのメインエントリポイント
 */
export async function runCloudOutageJob(
  env: Env,
  options?: { dryRun?: boolean },
  deps?: CloudOutageJobDeps,
): Promise<JobExecutionSummary> {
  const dryRun = Boolean(options?.dryRun);
  const alertRepo = new AlertRepository(env.DB);
  const jobRunRepo = new JobRunRepository(env.DB);
  const stateRepo = new CollectorStateRepository(env.DB);
  const notifier = createNotifier(env, { dryRun });
  const analyzer = deps?.analyzer ?? new GeminiAnalyzer(env.GEMINI_API_KEY, env.GEMINI_MODEL);

  const defaultCollectors: Collector[] = [
    new AzureStatusCollector(),
    new AzureDevOpsCollector(),
    new M365PublicCollector(),
  ];
  // Entra ID 認証情報が設定されている場合のみ Graph Service Health API を追加
  if (M365GraphCollector.isConfigured(env)) {
    defaultCollectors.push(new M365GraphCollector());
  }
  const collectors = deps?.collectors ?? defaultCollectors;

  const runId = dryRun ? null : await jobRunRepo.startRun('CLOUD_OUTAGE');
  const errors: string[] = [];
  const allCollected: RawCollectedItem[] = [];
  let azdoCollectorSucceeded = false;
  let azdoActiveIds = new Set<string>();
  let candidateCount = 0;
  let analyzedCount = 0;
  let notifiedCount = 0;

  try {
    // 各コレクターを独立して実行し、1つの失敗が他の監視ソースを止めないようにする
    for (const collector of collectors) {
      try {
        const res = await collector.collect({ env, stateRepo, fetchFn: deps?.fetchFn });
        allCollected.push(...res.items);
        if (collector.source === 'AZURE_DEVOPS') {
          azdoCollectorSucceeded = true;
          azdoActiveIds = new Set(res.items.map((i) => i.externalId));
        }
      } catch (err) {
        errors.push(`${collector.source}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    // 1. 新規および本文が更新された障害アイテムだけを AI 分析候補に絞り込む
    const itemsToProcess: Array<{
      item: RawCollectedItem;
      contentHash: string;
      existing: Awaited<ReturnType<AlertRepository['findBySourceAndExternalId']>>;
    }> = [];

    for (const item of allCollected) {
      const contentHash = await sha256Hex(`${item.title}\n${item.description}`);
      const existing = await alertRepo.findBySourceAndExternalId(item.source, item.externalId);
      if (existing && existing.content_hash === contentHash) {
        if (!dryRun) {
          await alertRepo.touchLastChecked(item.source, item.externalId);
        }
        continue;
      }
      itemsToProcess.push({ item, contentHash, existing });
    }

    candidateCount = itemsToProcess.length;

    for (const { item, contentHash, existing } of itemsToProcess.slice(
      0,
      JOB_LIMITS.MAX_OUTAGE_ANALYZE_PER_RUN,
    )) {
      try {
        const { result, rawJson } = await analyzer.analyzeCloudOutage(item);
        analyzedCount++;

        const category: AlertCategory = result.platform === 'M365' ? 'M365_OUTAGE' : 'AZURE_OUTAGE';
        const wasAlreadyNotified = existing?.notification_status === 'SENT';
        const statusChanged = existing ? existing.incident_status !== result.incident_status : true;

        // 初回取得時点で既に RESOLVED の古い障害は通知スパム防止のためスキップ
        const isInitialAlreadyResolved = !existing && result.incident_status === 'RESOLVED';

        const shouldNotify =
          result.is_relevant &&
          !isInitialAlreadyResolved &&
          (!wasAlreadyNotified || statusChanged);

        let notificationStatus: NotificationStatus = existing?.notification_status ?? 'SKIPPED';
        let notifiedAt: string | null = null;

        if (!result.is_relevant || isInitialAlreadyResolved) {
          notificationStatus = 'SKIPPED';
        } else if (shouldNotify) {
          const payload: AlertNotification = {
            category,
            severity: result.severity,
            titleJa: result.title_ja,
            summaryJa: result.summary_ja,
            actionOrImpactJa: result.impact_ja,
            affectedTargets:
              result.affected_services.length > 0 ? result.affected_services : item.matchedHints,
            affectedRegions: result.affected_regions,
            incidentStatus: result.incident_status,
            sourceName: item.source,
            externalId: item.externalId,
            url: item.url,
            publishedAt: item.publishedAt ?? item.updatedAt,
          };

          try {
            await notifier.sendImmediateAlert(payload);
            notificationStatus = 'SENT';
            notifiedAt = new Date().toISOString();
            notifiedCount++;
          } catch (notifyErr) {
            notificationStatus = 'FAILED';
            errors.push(
              `notify(${item.externalId}): ${
                notifyErr instanceof Error ? notifyErr.message : String(notifyErr)
              }`,
            );
          }
        }

        if (!dryRun) {
          await alertRepo.upsertAlert({
            category,
            source: item.source,
            externalId: item.externalId,
            contentHash,
            rawTitle: item.title,
            rawUrl: item.url,
            publishedAt: item.publishedAt,
            updatedAt: item.updatedAt,
            isRelevant: result.is_relevant,
            severity: result.severity,
            incidentStatus: result.incident_status,
            affectedStacks:
              result.affected_services.length > 0 ? result.affected_services : item.matchedHints,
            affectedRegions: result.affected_regions,
            titleJa: result.title_ja,
            summaryJa: result.summary_ja,
            actionOrImpactJa: result.impact_ja,
            aiReasonJa: result.reason_ja,
            aiRawJson: rawJson,
            notificationStatus,
            notifiedAt,
          });
        }
      } catch (err) {
        errors.push(`analyze(${item.externalId}): ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    // 2. Azure DevOps が healthy に戻った場合の自動復旧通知
    // （API 取得自体が失敗した際に誤って復旧扱いしないよう `azdoCollectorSucceeded` を必須とする）
    if (azdoCollectorSucceeded) {
      const activeAzdoAlerts = await alertRepo.listActiveOutagesBySource('AZURE_DEVOPS');
      for (const active of activeAzdoAlerts) {
        if (azdoActiveIds.has(active.external_id)) continue;

        const resolvedPayload: AlertNotification = {
          category: 'AZURE_OUTAGE',
          severity: active.severity === 'NONE' ? 'LOW' : active.severity,
          titleJa: `${active.title_ja ?? active.raw_title}（復旧確認）`,
          summaryJa:
            'Azure DevOps Status API で対象リージョンのステータスが正常（Healthy）に戻ったことを確認しました。',
          actionOrImpactJa: '影響を受けていたパイプラインやリポジトリ操作の復旧をご確認ください。',
          affectedTargets: safeJsonArray(active.affected_stacks),
          affectedRegions: safeJsonArray(active.affected_regions),
          incidentStatus: 'RESOLVED',
          sourceName: active.source,
          externalId: active.external_id,
          url: active.raw_url,
        };

        try {
          await notifier.sendImmediateAlert(resolvedPayload);
          notifiedCount++;
          if (!dryRun) {
            await alertRepo.upsertAlert({
              category: 'AZURE_OUTAGE',
              source: active.source,
              externalId: active.external_id,
              contentHash: `${active.content_hash}:resolved`,
              rawTitle: active.raw_title,
              rawUrl: active.raw_url,
              publishedAt: active.published_at ?? undefined,
              updatedAt: new Date().toISOString(),
              isRelevant: true,
              severity: active.severity,
              incidentStatus: 'RESOLVED',
              affectedStacks: safeJsonArray(active.affected_stacks),
              affectedRegions: safeJsonArray(active.affected_regions),
              titleJa: resolvedPayload.titleJa,
              summaryJa: resolvedPayload.summaryJa,
              actionOrImpactJa: resolvedPayload.actionOrImpactJa,
              aiReasonJa: 'Azure DevOps Status API が healthy へ復帰',
              aiRawJson: active.ai_raw_json ?? undefined,
              notificationStatus: 'SENT',
              notifiedAt: new Date().toISOString(),
            });
          }
        } catch (err) {
          errors.push(
            `resolve(${active.external_id}): ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }

    // 実行結果ステータス判定およびジョブ履歴の記録・エラー時の毎回即時通知
    const allCollectorsFailed = errors.length >= collectors.length && allCollected.length === 0;
    const status = allCollectorsFailed
      ? 'FAILED'
      : errors.length > 0
        ? 'PARTIAL_ERROR'
        : 'SUCCESS';

    if (runId !== null) {
      await jobRunRepo.finishRun(runId, {
        status,
        fetchedCount: allCollected.length,
        analyzedCount,
        notifiedCount,
        errorMessage:
          errors.length > 0 ? errors.join('\n').slice(0, JOB_LIMITS.ERROR_LOG_MAX_LENGTH) : undefined,
      });
    }

    if (!dryRun && status !== 'SUCCESS') {
      await notifyJobErrorSafely(notifier, {
        jobType: 'CLOUD_OUTAGE',
        status,
        errors,
      });
    }

    return {
      jobType: 'CLOUD_OUTAGE',
      status,
      dryRun,
      fetchedCount: allCollected.length,
      candidateCount,
      analyzedCount,
      notifiedCount,
      queuedForDigestCount: 0,
      errors,
    };
  } catch (err) {
    // D1 クエリ失敗などジョブ自体が停止する想定外例外を捕捉して即時通知する
    const message = err instanceof Error ? err.stack ?? err.message : String(err);
    const fatalErrors = [...errors, `fatal: ${message}`];
    if (runId !== null) {
      await jobRunRepo
        .finishRun(runId, {
          status: 'FAILED',
          fetchedCount: allCollected.length,
          analyzedCount,
          notifiedCount,
          errorMessage: fatalErrors.join('\n').slice(0, JOB_LIMITS.ERROR_LOG_MAX_LENGTH),
        })
        .catch((dbErr) => console.error('[alert-worker] Failed to record failed job run:', dbErr));
    }
    if (!dryRun) {
      await notifyJobErrorSafely(notifier, {
        jobType: 'CLOUD_OUTAGE',
        status: 'FAILED',
        errors: fatalErrors,
      });
    }
    throw markErrorAsNotified(err);
  }
}
