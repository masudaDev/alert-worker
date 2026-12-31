import { GeminiAnalyzer } from '../analyzer/gemini';
import { AzureDevOpsCollector } from '../collectors/azure-devops';
import { AzureStatusCollector } from '../collectors/azure-status';
import { M365GraphCollector } from '../collectors/m365-graph';
import { M365PublicCollector } from '../collectors/m365-public';
import type { Collector } from '../collectors/types';
import {
  AlertRepository,
  CollectorStateRepository,
  JobRunRepository,
} from '../db/repository';
import { createNotifier } from '../notifiers';
import type { AlertNotification } from '../notifiers/notifier';
import type {
  AlertCategory,
  Env,
  JobExecutionSummary,
  NotificationStatus,
  RawCollectedItem,
} from '../types';
import { sha256Hex } from '../utils/hash';

const MAX_OUTAGE_ANALYZE_PER_RUN = 10;

export interface CloudOutageJobDeps {
  collectors?: Collector[];
  analyzer?: GeminiAnalyzer;
  fetchFn?: typeof fetch;
}

function safeJsonArray(jsonStr: string | null | undefined): string[] {
  if (!jsonStr) return [];
  try {
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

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
  if (M365GraphCollector.isConfigured(env)) {
    defaultCollectors.push(new M365GraphCollector());
  }
  const collectors = deps?.collectors ?? defaultCollectors;

  const runId = dryRun ? null : await jobRunRepo.startRun('CLOUD_OUTAGE');
  const errors: string[] = [];
  const allCollected: RawCollectedItem[] = [];
  let azdoCollectorSucceeded = false;
  let azdoActiveIds = new Set<string>();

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

  let candidateCount = 0;
  let analyzedCount = 0;
  let notifiedCount = 0;

  // 1. 新規および更新された障害アイテムを分析・通知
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

  for (const { item, contentHash, existing } of itemsToProcess.slice(0, MAX_OUTAGE_ANALYZE_PER_RUN)) {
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
  if (azdoCollectorSucceeded) {
    const activeAzdoAlerts = await alertRepo.listActiveOutagesBySource('AZURE_DEVOPS');
    for (const active of activeAzdoAlerts) {
      if (azdoActiveIds.has(active.external_id)) continue;

      const resolvedPayload: AlertNotification = {
        category: 'AZURE_OUTAGE',
        severity: active.severity === 'NONE' ? 'LOW' : active.severity,
        titleJa: `${active.title_ja ?? active.raw_title}（復旧確認）`,
        summaryJa: 'Azure DevOps Status API で対象リージョンのステータスが正常（Healthy）に戻ったことを確認しました。',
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
      errorMessage: errors.length > 0 ? errors.join('\n').slice(0, 2000) : undefined,
    });

    if (status === 'FAILED') {
      const recent = await jobRunRepo.getRecentRuns('CLOUD_OUTAGE', 3);
      if (recent.length >= 3 && recent.every((r) => r.status === 'FAILED')) {
        await notifier
          .sendSystemNotice({
            level: 'ERROR',
            title: 'クラウド障害監視ジョブ（Azure/M365）が3回連続で失敗しています',
            message: errors.join('\n'),
          })
          .catch(() => {});
      }
    }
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
}
