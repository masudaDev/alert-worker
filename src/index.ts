import { M365GraphCollector } from './collectors/m365-graph';
import { TECH_STACK_PROFILE } from './config/tech-stack';
import { JobRunRepository } from './db/repository';
import { runCloudOutageJob } from './jobs/cloud-outage';
import { runDailyDigestJob } from './jobs/daily-digest';
import { runVulnerabilityJob } from './jobs/vulnerability';
import { createNotifier } from './notifiers';
import type { Env } from './types';
import { formatJstDateTime } from './utils/date';

const CRON_CLOUD_OUTAGE = '*/10 * * * *';
const CRON_VULNERABILITY = '0 */3 * * *';
const CRON_DAILY_DIGEST = '0 0 * * *';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

function timingSafeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function isAuthorized(request: Request, env: Env): { ok: boolean; error?: Response } {
  if (!env.ADMIN_API_TOKEN) {
    return {
      ok: false,
      error: jsonResponse({ error: 'ADMIN_API_TOKEN is not configured' }, 500),
    };
  }
  const auth = request.headers.get('Authorization') ?? '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match?.[1] || !timingSafeEqual(match[1], env.ADMIN_API_TOKEN)) {
    return { ok: false, error: jsonResponse({ error: 'Unauthorized' }, 401) };
  }
  return { ok: true };
}

export default {
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const task = (async () => {
      switch (controller.cron) {
        case CRON_CLOUD_OUTAGE:
          await runCloudOutageJob(env);
          break;
        case CRON_VULNERABILITY:
          await runVulnerabilityJob(env);
          break;
        case CRON_DAILY_DIGEST:
          await runDailyDigestJob(env);
          break;
        default:
          // ローカル開発時 (`wrangler dev --test-scheduled`) 等のフォールバック
          await runCloudOutageJob(env);
          break;
      }
    })();

    ctx.waitUntil(task);
  },

  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const auth = isAuthorized(request, env);
    if (!auth.ok) {
      return auth.error!;
    }

    const url = new URL(request.url);
    const dryRun = url.searchParams.get('dryRun') === 'true';

    try {
      if (request.method === 'GET' && url.pathname === '/health') {
        const jobRunRepo = new JobRunRepository(env.DB);
        const latestRuns = await jobRunRepo.getLatestByAllJobTypes();
        return jsonResponse({
          status: 'ok',
          timestampJst: formatJstDateTime(),
          notifyChannels: env.NOTIFY_CHANNELS ?? 'slack',
          geminiModel: env.GEMINI_MODEL ?? 'gemini-3.5-flash-lite',
          m365GraphEnabled: M365GraphCollector.isConfigured(env),
          configuredVersions: TECH_STACK_PROFILE.map((s) => ({
            name: s.name,
            versions: s.versions,
          })),
          latestRuns,
        });
      }

      if (request.method === 'POST' && url.pathname === '/trigger/outage') {
        const result = await runCloudOutageJob(env, { dryRun });
        return jsonResponse(result);
      }

      if (request.method === 'POST' && url.pathname === '/trigger/vulnerability') {
        const result = await runVulnerabilityJob(env, { dryRun });
        return jsonResponse(result);
      }

      if (request.method === 'POST' && url.pathname === '/trigger/digest') {
        const result = await runDailyDigestJob(env, { dryRun });
        return jsonResponse(result);
      }

      if (request.method === 'POST' && url.pathname === '/trigger/test-notify') {
        const notifier = createNotifier(env, { dryRun });
        await notifier.sendSystemNotice({
          level: 'INFO',
          title: 'alert-worker テスト通知',
          message: `通知チャネル (${notifier.name}) の疎通確認に成功しました (${formatJstDateTime()})。`,
        });
        return jsonResponse({
          ok: true,
          channel: notifier.name,
          dryRun,
        });
      }

      return jsonResponse({ error: 'Not Found' }, 404);
    } catch (err) {
      return jsonResponse(
        {
          error: err instanceof Error ? err.message : String(err),
        },
        500,
      );
    }
  },
};
