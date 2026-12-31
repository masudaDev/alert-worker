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

function escapeSlackMrkdwn(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function truncate(text: string, maxLen: number): string {
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

export class SlackWebhookNotifier implements Notifier {
  readonly name = 'slack';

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
    const color = notice.level === 'ERROR' ? '#9B59B6' : '#2ECC71';
    const emoji = notice.level === 'ERROR' ? '🛠️' : '💚';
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
                text: truncate(`${emoji} ${notice.title}`, 145),
              },
            },
            {
              type: 'section',
              text: {
                type: 'mrkdwn',
                text: truncate(escapeSlackMrkdwn(notice.message), 2900),
              },
            },
          ],
        },
      ],
    };
    await this.postToSlack(payload);
  }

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
      148,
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
          text: `*概要:*\n${truncate(escapeSlackMrkdwn(alert.summaryJa), 2500)}`,
        },
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*${actionHeading}:*\n${truncate(escapeSlackMrkdwn(alert.actionOrImpactJa), 2500)}`,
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
   * Slack Block Kit の 50ブロック制限を超えないようチャンク分割して生成
   */
  buildDigestPayloads(digest: DigestNotification): SlackPayload[] {
    const CHUNK_SIZE = 10;
    const chunks: AlertNotification[][] = [];
    for (let i = 0; i < digest.items.length; i += CHUNK_SIZE) {
      chunks.push(digest.items.slice(i, i + CHUNK_SIZE));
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
          text: { type: 'plain_text', text: truncate(title, 148) },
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
                  truncate(escapeSlackMrkdwn(item.summaryJa), 400),
                  `*対応:* ${truncate(escapeSlackMrkdwn(item.actionOrImpactJa), 250)}  |  ${linkText}`,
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
            color: '#F1C40F',
            blocks,
          },
        ],
      };
    });
  }

  private async postToSlack(payload: SlackPayload): Promise<void> {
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
