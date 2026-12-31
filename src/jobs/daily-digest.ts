/**
 * 日次ダイジェスト & 週次稼働ハートビート送信ジョブ（毎日 09:00 JST 実行）。
 *
 * - D1 に `PENDING_DIGEST` として蓄積された MEDIUM / LOW 脆弱性をまとめて 1 通の通知として送信する
 * - 毎週月曜（かつ `ENABLE_WEEKLY_HEARTBEAT=true`）は、蓄積が 0 件でも直近 7 日間の稼働サマリーを送信する
 */
import { APP_CONSTANTS, JOB_LIMITS } from '../config/constants';
import { AlertRepository, JobRunRepository } from '../db/repository';
import { createNotifier } from '../notifiers';
import type { AlertNotification } from '../notifiers/notifier';
import type { ActionableSeverity, Env, JobExecutionSummary } from '../types';
import { formatJstDate, isJstMonday } from '../utils/date';

/** D1 に保存された JSON 配列文字列を安全に `string[]` へ復元する */
function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

/**
 * 日次ダイジェストジョブのメインエントリポイント
 */
export async function runDailyDigestJob(
  env: Env,
  options?: { dryRun?: boolean; now?: Date },
): Promise<JobExecutionSummary> {
  const dryRun = Boolean(options?.dryRun);
  const now = options?.now ?? new Date();
  const alertRepo = new AlertRepository(env.DB);
  const jobRunRepo = new JobRunRepository(env.DB);
  const notifier = createNotifier(env, { dryRun });

  const runId = dryRun ? null : await jobRunRepo.startRun('DIGEST');
  const errors: string[] = [];

  const pending = await alertRepo.listPendingDigest(JOB_LIMITS.DIGEST_MAX_ITEMS);
  const enableWeeklyHeartbeat =
    (env.ENABLE_WEEKLY_HEARTBEAT ?? APP_CONSTANTS.DEFAULT_ENABLE_WEEKLY_HEARTBEAT).toLowerCase() ===
    'true';
  const sendHeartbeat = enableWeeklyHeartbeat && isJstMonday(now);

  let weeklyHeartbeatSummary: string | undefined;
  if (sendHeartbeat) {
    const summary = await jobRunRepo.getWeeklySummary();
    weeklyHeartbeatSummary = `直近7日間のジョブ実行: ${summary.totalRuns}回 / エラー: ${summary.errorRuns}回 / 通知件数: ${summary.totalNotified}件（正常稼働中）`;
  }

  let notifiedCount = 0;

  // ダイジェスト対象が 1 件以上あるか、月曜ハートビート送信日の場合のみ通知を実行
  if (pending.length > 0 || sendHeartbeat) {
    const items: AlertNotification[] = pending.map((row) => ({
      category: row.category,
      severity: (row.severity === 'NONE' ? 'LOW' : row.severity) as ActionableSeverity,
      titleJa: row.title_ja ?? row.raw_title,
      summaryJa: row.summary_ja ?? row.raw_title,
      actionOrImpactJa: row.action_or_impact_ja ?? '公式情報を確認してください。',
      affectedTargets: parseJsonStringArray(row.affected_stacks),
      affectedRegions: parseJsonStringArray(row.affected_regions),
      versionImpact: row.version_impact ?? undefined,
      sourceName: row.source,
      externalId: row.external_id,
      url: row.raw_url,
      publishedAt: row.published_at ?? undefined,
    }));

    try {
      await notifier.sendDigest({
        dateLabel: formatJstDate(now),
        items,
        weeklyHeartbeatSummary,
      });

      // ハートビートのみの送信時は 1 件としてカウント
      notifiedCount = items.length > 0 ? items.length : 1;
      if (!dryRun && pending.length > 0) {
        await alertRepo.markAlertsSent(pending.map((p) => p.id));
      }
    } catch (err) {
      errors.push(`digest: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const status = errors.length > 0 ? 'FAILED' : 'SUCCESS';
  if (runId !== null) {
    await jobRunRepo.finishRun(runId, {
      status,
      fetchedCount: pending.length,
      analyzedCount: 0,
      notifiedCount,
      errorMessage:
        errors.length > 0 ? errors.join('\n').slice(0, JOB_LIMITS.ERROR_LOG_MAX_LENGTH) : undefined,
    });
  }

  return {
    jobType: 'DIGEST',
    status,
    dryRun,
    fetchedCount: pending.length,
    candidateCount: pending.length,
    analyzedCount: 0,
    notifiedCount,
    queuedForDigestCount: 0,
    errors,
  };
}
