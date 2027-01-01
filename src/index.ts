/**
 * Cloudflare Workers のメインエントリポイント。
 *
 * - `scheduled`: Cron Triggers（10分おきの障害監視 / 3時間おきの脆弱性監視 / 毎朝の日次ダイジェスト）を実行
 * - `fetch`: Bearer トークン認証付きの管理用 HTTP API（/health・手動トリガー）を提供
 */
import { GhsaCollector } from './collectors/ghsa';
import { M365GraphCollector } from './collectors/m365-graph';
import {
  API_PATHS,
  APP_CONSTANTS,
  CRON_SCHEDULES,
  GEMINI_CONFIG,
} from './config/constants';
import { TECH_STACK_PROFILE } from './config/tech-stack';
import { JobRunRepository } from './db/repository';
import { runCloudOutageJob } from './jobs/cloud-outage';
import { runDailyDigestJob } from './jobs/daily-digest';
import { runVulnerabilityJob } from './jobs/vulnerability';
import { createNotifier, notifyScheduledCrashSafely } from './notifiers';
import type { Env } from './types';
import { formatJstDateTime } from './utils/date';

/**
 * 整形済み JSON レスポンスを生成するヘルパー
 */
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

/**
 * タイミング攻撃を避けるための定数時間文字列比較。
 * 管理用 API トークンの検証に使用する。
 */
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

/**
 * Authorization: Bearer <ADMIN_API_TOKEN> ヘッダを検証する。
 * Secret 未設定時は 500、認証不一致時は 401 を返す。
 */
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
  /**
   * Cron Triggers から呼び出される定期実行ハンドラ。
   * wrangler.toml の `crons` に定義した式に応じて実行ジョブを振り分ける。
   */
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const task = (async () => {
      try {
        switch (controller.cron) {
          case CRON_SCHEDULES.CLOUD_OUTAGE:
            await runCloudOutageJob(env);
            break;
          case CRON_SCHEDULES.VULNERABILITY:
            await runVulnerabilityJob(env);
            break;
          case CRON_SCHEDULES.DAILY_DIGEST:
            await runDailyDigestJob(env);
            break;
          default:
            // ローカル開発時 (`wrangler dev --test-scheduled`) 等のフォールバック
            await runCloudOutageJob(env);
            break;
        }
      } catch (err) {
        // ジョブ起動前の設定不備や想定外例外で停止した場合も必ずシステムエラー通知を試みる
        await notifyScheduledCrashSafely(env, controller.cron, err);
      }
    })();

    // Cron ハンドラ終了後も非同期ジョブが最後まで完了するよう waitUntil へ登録
    ctx.waitUntil(task);
  },

  /**
   * 管理用 HTTP API ハンドラ。
   * クエリ `?dryRun=true` を付けると DB 更新・通知送信を行わずに動作確認できる。
   */
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const auth = isAuthorized(request, env);
    if (!auth.ok) {
      return auth.error!;
    }

    const url = new URL(request.url);
    const dryRun = url.searchParams.get('dryRun') === 'true';

    try {
      // GET /health: 設定状況と各ジョブの最終実行履歴を返す
      if (request.method === 'GET' && url.pathname === API_PATHS.HEALTH) {
        const jobRunRepo = new JobRunRepository(env.DB);
        const latestRuns = await jobRunRepo.getLatestByAllJobTypes();
        return jsonResponse({
          status: 'ok',
          timestampJst: formatJstDateTime(),
          notifyChannels: env.NOTIFY_CHANNELS ?? APP_CONSTANTS.DEFAULT_NOTIFY_CHANNEL,
          geminiModel: env.GEMINI_MODEL ?? GEMINI_CONFIG.DEFAULT_MODEL,
          ghsaTokenConfigured: GhsaCollector.hasToken(env),
          m365GraphEnabled: M365GraphCollector.isConfigured(env),
          configuredVersions: TECH_STACK_PROFILE.map((s) => ({
            name: s.name,
            versions: s.versions,
          })),
          latestRuns,
        });
      }

      // POST /trigger/outage: クラウド障害監視ジョブの手動実行
      if (request.method === 'POST' && url.pathname === API_PATHS.TRIGGER_OUTAGE) {
        const result = await runCloudOutageJob(env, { dryRun });
        return jsonResponse(result);
      }

      // POST /trigger/vulnerability: 脆弱性監視ジョブの手動実行
      if (request.method === 'POST' && url.pathname === API_PATHS.TRIGGER_VULNERABILITY) {
        const result = await runVulnerabilityJob(env, { dryRun });
        return jsonResponse(result);
      }

      // POST /trigger/digest: 日次ダイジェストジョブの手動実行
      if (request.method === 'POST' && url.pathname === API_PATHS.TRIGGER_DIGEST) {
        const result = await runDailyDigestJob(env, { dryRun });
        return jsonResponse(result);
      }

      // POST /trigger/test-notify: 通知チャネルの疎通テスト送信
      if (request.method === 'POST' && url.pathname === API_PATHS.TRIGGER_TEST_NOTIFY) {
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
