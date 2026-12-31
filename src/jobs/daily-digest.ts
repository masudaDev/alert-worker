import { AlertRepository, JobRunRepository } from '../db/repository';
import { createNotifier } from '../notifiers';
import type { AlertNotification } from '../notifiers/notifier';
import type { ActionableSeverity, Env, JobExecutionSummary } from '../types';
import { formatJstDate, isJstMonday } from '../utils/date';

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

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

  const pending = await alertRepo.listPendingDigest(50);
  const enableWeeklyHeartbeat = (env.ENABLE_WEEKLY_HEARTBEAT ?? 'true').toLowerCase() === 'true';
  const sendHeartbeat = enableWeeklyHeartbeat && isJstMonday(now);

  let weeklyHeartbeatSummary: string | undefined;
  if (sendHeartbeat) {
    const summary = await jobRunRepo.getWeeklySummary();
    weeklyHeartbeatSummary = `直近7日間のジョブ実行: ${summary.totalRuns}回 / エラー: ${summary.errorRuns}回 / 通知件数: ${summary.totalNotified}件（正常稼働中）`;
  }

  let notifiedCount = 0;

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
      errorMessage: errors.length > 0 ? errors.join('\n').slice(0, 2000) : undefined,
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
