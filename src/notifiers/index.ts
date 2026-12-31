/**
 * 環境変数 `NOTIFY_CHANNELS` に基づいて適切な `Notifier` インスタンスを組み立てるファクトリ。
 *
 * - `dryRun: true` の場合は外部送信を行わない `NoopNotifier` を返す
 * - 複数チャネル指定時（例: `"slack,email"`）は `CompositeNotifier` でラップして並列送信する
 */
import { APP_CONSTANTS } from '../config/constants';
import type { Env } from '../types';
import { ResendEmailNotifier } from './email';
import { CompositeNotifier, NoopNotifier, type Notifier } from './notifier';
import { SlackWebhookNotifier } from './slack';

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
