/**
 * 環境変数 `NOTIFY_CHANNELS` に基づいて適切な `Notifier` インスタンスを組み立てるファクトリ、
 * およびシステムエラー発生時の安全な通知ヘルパー群。
 *
 * - `dryRun: true` の場合は外部送信を行わない `NoopNotifier` を返す
 * - 複数チャネル指定時（例: `"slack,email"`）は `CompositeNotifier` でラップして並列送信する
 */
import { APP_CONSTANTS, JOB_TYPE_LABELS } from '../config/constants';
import type { Env, JobStatus, JobType } from '../types';
import { formatJstDateTime } from '../utils/date';
import { ResendEmailNotifier } from './email';
import { CompositeNotifier, NoopNotifier, type Notifier } from './notifier';
import { SlackWebhookNotifier } from './slack';

/** ジョブ側でシステムエラー通知済みであることを示すシンボル（二重通知防止用） */
const SYSTEM_ERROR_NOTIFIED_SYMBOL = Symbol('systemErrorNotified');

interface NotifiedError extends Error {
  [SYSTEM_ERROR_NOTIFIED_SYMBOL]?: boolean;
}

/**
 * 例外オブジェクトに「システムエラー通知済み」マークを付与して返す。
 * ジョブ内部で通知した例外を再スローした際、`scheduled` 側での重複送信を防ぐ。
 */
export function markErrorAsNotified(err: unknown): Error {
  const errorObj: NotifiedError = err instanceof Error ? err : new Error(String(err));
  errorObj[SYSTEM_ERROR_NOTIFIED_SYMBOL] = true;
  return errorObj;
}

/**
 * 例外オブジェクトが既にシステムエラー通知済みかどうかを判定する
 */
export function isErrorAlreadyNotified(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    Boolean((err as NotifiedError)[SYSTEM_ERROR_NOTIFIED_SYMBOL])
  );
}

/**
 * 実行環境の設定に応じて通知クライアントを生成する
 */
export function createNotifier(env: Env, options?: { dryRun?: boolean }): Notifier {
  if (options?.dryRun) {
    return new NoopNotifier();
  }

  const rawChannels = (env.NOTIFY_CHANNELS ?? APP_CONSTANTS.DEFAULT_NOTIFY_CHANNEL)
    .split(',')
    .map((c) => c.trim().toLowerCase())
    .filter(Boolean);

  const notifiers: Notifier[] = [];

  for (const ch of rawChannels) {
    if (ch === 'slack') {
      if (!env.SLACK_WEBHOOK_URL) {
        throw new Error('NOTIFY_CHANNELS includes "slack", but SLACK_WEBHOOK_URL is not set');
      }
      notifiers.push(new SlackWebhookNotifier(env.SLACK_WEBHOOK_URL));
    } else if (ch === 'email') {
      const toList = (env.EMAIL_TO ?? '')
        .split(',')
        .map((addr) => addr.trim())
        .filter(Boolean);
      if (!env.RESEND_API_KEY) {
        throw new Error('NOTIFY_CHANNELS includes "email", but RESEND_API_KEY is not set');
      }
      if (!env.EMAIL_FROM || toList.length === 0) {
        throw new Error('NOTIFY_CHANNELS includes "email", but EMAIL_FROM or EMAIL_TO is not set');
      }
      notifiers.push(
        new ResendEmailNotifier({
          apiKey: env.RESEND_API_KEY,
          from: env.EMAIL_FROM,
          to: toList,
        }),
      );
    } else {
      throw new Error(`Unsupported NOTIFY_CHANNELS entry: "${ch}"`);
    }
  }

  if (notifiers.length === 0) {
    throw new Error('No notification channels configured in NOTIFY_CHANNELS');
  }

  if (notifiers.length === 1 && notifiers[0]) {
    return notifiers[0];
  }

  return new CompositeNotifier(notifiers);
}

/**
 * ジョブ実行中に発生したエラー（FAILED / PARTIAL_ERROR / 未捕捉例外）を安全にシステムエラー通知する。
 * 通知先自体の障害で送信に失敗しても例外を再スローせず、Cloudflare ログへ記録する。
 */
export async function notifyJobErrorSafely(
  notifier: Notifier,
  params: {
    jobType: JobType;
    status: Exclude<JobStatus, 'SUCCESS'>;
    errors: string[];
  },
): Promise<void> {
  if (params.errors.length === 0) return;

  const jobLabel = JOB_TYPE_LABELS[params.jobType];
  const title = `${jobLabel}でエラーが発生しました (${params.status})`;
  const message = [
    `発生時刻: ${formatJstDateTime()}`,
    `ジョブ種別: ${params.jobType}`,
    `ステータス: ${params.status}`,
    '',
    '【エラー詳細】',
    ...params.errors,
  ].join('\n');

  try {
    await notifier.sendSystemNotice({
      level: 'ERROR',
      title,
      message,
    });
  } catch (notifyErr) {
    console.error(
      `[alert-worker] Failed to deliver system error notice for ${params.jobType}:`,
      notifyErr,
    );
  }
}

/**
 * Cron ハンドラ（scheduled）で捕捉された想定外エラーを安全に通知する。
 * ジョブ内部で既に通知済みの例外は二重送信を避けてスキップする。
 */
export async function notifyScheduledCrashSafely(
  env: Env,
  cronExpression: string,
  err: unknown,
): Promise<void> {
  console.error(`[alert-worker] Unhandled error in scheduled("${cronExpression}"):`, err);

  if (isErrorAlreadyNotified(err)) {
    return;
  }

  try {
    const notifier = createNotifier(env);
    const detail = err instanceof Error ? err.stack ?? err.message : String(err);
    await notifier.sendSystemNotice({
      level: 'ERROR',
      title: `Cron ジョブ (${cronExpression}) が想定外エラーで停止しました`,
      message: [
        `発生時刻: ${formatJstDateTime()}`,
        `Cron 式: ${cronExpression}`,
        '',
        '【エラー詳細】',
        detail,
      ].join('\n'),
    });
  } catch (notifyErr) {
    console.error('[alert-worker] Failed to deliver crash notice:', notifyErr);
  }
}
