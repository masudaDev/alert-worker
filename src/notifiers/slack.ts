/**
 * Slack Incoming Webhook（Block Kit）を用いた通知クライアント。
 *
 * 重要度別カラーバー付きの即時アラート、および Block Kit の 50 ブロック制限を超えないよう
 * 自動チャンク分割する日次ダイジェスト送信を提供する。
 */
import {
  NOTIFICATION_COLORS,
  NOTIFICATION_EMOJIS,
  SLACK_LIMITS,
} from '../config/constants';
import {
  type AlertNotification,
  type DigestNotification,
  type Notifier,
  type SystemNotice,
  getCategoryLabel,
  getSeverityColor,
  getSeverityEmoji,
  getVersionImpactLabel,
} from './notifier';

interface SlackBlock {
  type: string;
  [key: string]: unknown;
}

interface SlackPayload {
  text: string;
  attachments?: Array<{
    color: string;
    blocks: SlackBlock[];
  }>;
  blocks?: SlackBlock[];
}

/** Slack mrkdwn の特殊文字（&, <, >）をエスケープする */
function escapeSlackMrkdwn(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Slack Block Kit のフィールド文字数制限に収まるよう末尾を省略記号で切り詰める */
function truncate(text: string, maxLen: number): string {
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

export class SlackWebhookNotifier implements Notifier {
  readonly name = 'slack';

  /**
   * @param webhookUrl Slack Incoming Webhook URL
   * @param fetchFn テスト差し替え用の fetch 実装（Workers の `Illegal invocation` 回避のためラップ）
   */
  constructor(
    private readonly webhookUrl: string,
    private readonly fetchFn: typeof fetch = (input, init) => fetch(input, init),
  ) {}

  async sendImmediateAlert(alert: AlertNotification): Promise<void> {
    const payload = this.buildImmediatePayload(alert);
    await this.postToSlack(payload);
  }

  async sendDigest(digest: DigestNotification): Promise<void> {
    const payloads = this.buildDigestPayloads(digest);
    for (const payload of payloads) {
      await this.postToSlack(payload);
    }
  }

  async sendSystemNotice(notice: SystemNotice): Promise<void> {
    const color =
      notice.level === 'ERROR'
        ? NOTIFICATION_COLORS.SYSTEM_ERROR
        : NOTIFICATION_COLORS.SYSTEM_INFO;
    const emoji =
      notice.level === 'ERROR'
        ? NOTIFICATION_EMOJIS.SYSTEM_ERROR
        : NOTIFICATION_EMOJIS.SYSTEM_INFO;
    const payload: SlackPayload = {
      text: `${emoji} ${notice.title}`,
      attachments: [
        {
          color,
          blocks: [
            {
              type: 'header',
              text: {
                type: 'plain_text',
                text: truncate(`${emoji} ${notice.title}`, SLACK_LIMITS.SYSTEM_HEADER_MAX_LENGTH),
              },
            },
            {
              type: 'section',
              text: {
                type: 'mrkdwn',
                text: truncate(escapeSlackMrkdwn(notice.message), SLACK_LIMITS.SYSTEM_BODY_MAX_LENGTH),
              },
            },
          ],
        },
      ],
    };
    await this.postToSlack(payload);
  }

  /**
   * 即時アラート用の Slack Block Kit ペイロードを組み立てる
   */
  buildImmediatePayload(alert: AlertNotification): SlackPayload {
    const emoji = getSeverityEmoji(alert.severity, alert.incidentStatus);
    const categoryLabel = getCategoryLabel(alert.category);
    const statusSuffix =
      alert.incidentStatus === 'RESOLVED'
        ? ' [復旧]'
        : alert.incidentStatus && alert.incidentStatus !== 'UNKNOWN'
          ? ` [${alert.incidentStatus}]`
          : '';
    const headerText = truncate(
      `${emoji} [${alert.severity}] ${categoryLabel}${statusSuffix}: ${alert.titleJa}`,
      SLACK_LIMITS.HEADER_MAX_LENGTH,
    );

    const fields: Array<{ type: 'mrkdwn'; text: string }> = [
      {
        type: 'mrkdwn',
        text: `*対象:*\n${escapeSlackMrkdwn(alert.affectedTargets.join(', ') || '不明')}`,
      },
      {
        type: 'mrkdwn',
        text: `*ソース / ID:*\n${escapeSlackMrkdwn(`${alert.sourceName} (${alert.externalId})`)}`,
      },
    ];

    if (alert.affectedRegions && alert.affectedRegions.length > 0) {
      fields.push({
        type: 'mrkdwn',
        text: `*影響リージョン:*\n${escapeSlackMrkdwn(alert.affectedRegions.join(', '))}`,
      });
    }

    const versionLabel = getVersionImpactLabel(alert.versionImpact);
    if (versionLabel) {
      fields.push({
        type: 'mrkdwn',
        text: `*バージョン影響:*\n${escapeSlackMrkdwn(versionLabel)}`,
      });
    }

    const actionHeading = alert.category === 'VULNERABILITY' ? '推奨対応' : '想定影響・回避策';

    const blocks: SlackBlock[] = [
      {
        type: 'header',
        text: { type: 'plain_text', text: headerText },
      },
      {
        type: 'section',
        fields,
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*概要:*\n${truncate(escapeSlackMrkdwn(alert.summaryJa), SLACK_LIMITS.SECTION_TEXT_MAX_LENGTH)}`,
        },
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*${actionHeading}:*\n${truncate(escapeSlackMrkdwn(alert.actionOrImpactJa), SLACK_LIMITS.SECTION_TEXT_MAX_LENGTH)}`,
        },
      },
    ];

    if (alert.url) {
      blocks.push({
        type: 'context',
        elements: [
          {
            type: 'mrkdwn',
            text: `🔗 <${alert.url}|公式詳細ページを開く>${
              alert.publishedAt ? `  |  公開: ${escapeSlackMrkdwn(alert.publishedAt)}` : ''
            }`,
          },
        ],
      });
    }

    return {
      text: `${emoji} [${alert.severity}] ${alert.titleJa}`,
      attachments: [
        {
          color: getSeverityColor(alert.severity, alert.incidentStatus),
          blocks,
        },
      ],
    };
  }

  /**
   * Slack Block Kit の 50 ブロック制限を超えないようチャンク分割してダイジェストを生成する
   */
  buildDigestPayloads(digest: DigestNotification): SlackPayload[] {
    const chunkSize = SLACK_LIMITS.DIGEST_CHUNK_SIZE;
    const chunks: AlertNotification[][] = [];
    for (let i = 0; i < digest.items.length; i += chunkSize) {
      chunks.push(digest.items.slice(i, i + chunkSize));
    }
    if (chunks.length === 0) {
      chunks.push([]);
    }

    return chunks.map((chunk, chunkIdx) => {
      const partLabel = chunks.length > 1 ? ` (${chunkIdx + 1}/${chunks.length})` : '';
      const title = `📋 日次ダイジェスト (${digest.dateLabel})${partLabel} - ${digest.items.length}件`;
      const blocks: SlackBlock[] = [
        {
          type: 'header',
          text: { type: 'plain_text', text: truncate(title, SLACK_LIMITS.HEADER_MAX_LENGTH) },
        },
      ];

      if (chunk.length === 0) {
        blocks.push({
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: '本日のダイジェスト対象（MEDIUM / LOW 脆弱性）はありませんでした。',
          },
        });
      } else {
        for (const item of chunk) {
          const emoji = getSeverityEmoji(item.severity);
          const targets = item.affectedTargets.join(', ') || '対象技術';
          const linkText = item.url ? `<${item.url}|詳細>` : item.externalId;
          blocks.push(
            { type: 'divider' },
            {
              type: 'section',
              text: {
                type: 'mrkdwn',
                text: [
                  `${emoji} *[${item.severity}] ${escapeSlackMrkdwn(item.titleJa)}* (${escapeSlackMrkdwn(targets)})`,
                  truncate(escapeSlackMrkdwn(item.summaryJa), SLACK_LIMITS.DIGEST_SUMMARY_MAX_LENGTH),
                  `*対応:* ${truncate(escapeSlackMrkdwn(item.actionOrImpactJa), SLACK_LIMITS.DIGEST_ACTION_MAX_LENGTH)}  |  ${linkText}`,
                ].join('\n'),
              },
            },
          );
        }
      }

      if (chunkIdx === chunks.length - 1 && digest.weeklyHeartbeatSummary) {
        blocks.push(
          { type: 'divider' },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `💚 *週次稼働サマリー:* ${escapeSlackMrkdwn(digest.weeklyHeartbeatSummary)}`,
              },
            ],
          },
        );
      }

      return {
        text: title,
        attachments: [
          {
            color: NOTIFICATION_COLORS.DIGEST_ACCENT,
            blocks,
          },
        ],
      };
    });
  }

  /**
   * Slack Incoming Webhook へ JSON ペイロードを POST 送信する
   */
  private async postToSlack(payload: SlackPayload): Promise<void> {
    // Cloudflare Workers ランタイムの `Illegal invocation` 回避のためローカル変数へ取り出して呼ぶ
    const fetchFn = this.fetchFn;
    const res = await fetchFn(this.webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const body = await res.text();
      throw new Error(`Slack webhook failed (${res.status}): ${body}`);
    }
  }
}
