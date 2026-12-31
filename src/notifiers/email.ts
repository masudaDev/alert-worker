/**
 * Resend API を用いたメール通知クライアント。
 *
 * 即時アラート・日次ダイジェスト・システム通知それぞれについて、
 * レスポンシブな HTML 本文とプレーンテキスト本文の両方を生成して送信する。
 */
import { EXTERNAL_URLS, NOTIFICATION_COLORS } from '../config/constants';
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

/** HTML 埋め込み時の XSS / レイアウト崩れ防止用エスケープ */
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Resend メール送信クライアントの設定オプション */
export interface ResendEmailOptions {
  apiKey: string;
  from: string;
  to: string[];
}

export class ResendEmailNotifier implements Notifier {
  readonly name = 'email';

  /**
   * @param options Resend API キー・送信元・送信先リスト
   * @param fetchFn テスト差し替え用の fetch 実装（Workers の `Illegal invocation` 回避のためラップ）
   */
  constructor(
    private readonly options: ResendEmailOptions,
    private readonly fetchFn: typeof fetch = (input, init) => fetch(input, init),
  ) {}

  async sendImmediateAlert(alert: AlertNotification): Promise<void> {
    const { subject, html, text } = this.buildImmediateEmail(alert);
    await this.sendEmail(subject, html, text);
  }

  async sendDigest(digest: DigestNotification): Promise<void> {
    const { subject, html, text } = this.buildDigestEmail(digest);
    await this.sendEmail(subject, html, text);
  }

  async sendSystemNotice(notice: SystemNotice): Promise<void> {
    const prefix = notice.level === 'ERROR' ? '[SYSTEM ERROR]' : '[HEARTBEAT]';
    const color =
      notice.level === 'ERROR'
        ? NOTIFICATION_COLORS.SYSTEM_ERROR
        : NOTIFICATION_COLORS.SYSTEM_INFO;
    const subject = `${prefix} ${notice.title}`;
    const html = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 680px; margin: 0 auto; color: #1f2937;">
        <div style="border-left: 5px solid ${color}; padding: 12px 16px; background: #f9fafb; border-radius: 4px;">
          <h2 style="margin: 0 0 8px 0; font-size: 18px;">${escapeHtml(notice.title)}</h2>
          <p style="margin: 0; white-space: pre-wrap; line-height: 1.6;">${escapeHtml(notice.message)}</p>
        </div>
      </div>
    `;
    const text = `${notice.title}\n\n${notice.message}`;
    await this.sendEmail(subject, html, text);
  }

  /**
   * 即時アラート用の件名・HTML 本文・プレーンテキスト本文を組み立てる
   */
  buildImmediateEmail(alert: AlertNotification): { subject: string; html: string; text: string } {
    const emoji = getSeverityEmoji(alert.severity, alert.incidentStatus);
    const categoryLabel = getCategoryLabel(alert.category);
    const color = getSeverityColor(alert.severity, alert.incidentStatus);
    const statusBadge =
      alert.incidentStatus === 'RESOLVED'
        ? '[復旧]'
        : alert.incidentStatus && alert.incidentStatus !== 'UNKNOWN'
          ? `[${alert.incidentStatus}]`
          : '';

    const subject = `${emoji} [${alert.severity}][${categoryLabel}]${statusBadge} ${alert.titleJa}`;
    const actionHeading = alert.category === 'VULNERABILITY' ? '推奨対応' : '想定影響・回避策';
    const versionLabel = getVersionImpactLabel(alert.versionImpact);

    const metaRows = [
      `<tr><td style="padding:4px 8px;color:#6b7280;width:130px;">対象</td><td style="padding:4px 8px;"><strong>${escapeHtml(alert.affectedTargets.join(', ') || '不明')}</strong></td></tr>`,
      alert.affectedRegions && alert.affectedRegions.length > 0
        ? `<tr><td style="padding:4px 8px;color:#6b7280;">影響リージョン</td><td style="padding:4px 8px;">${escapeHtml(alert.affectedRegions.join(', '))}</td></tr>`
        : '',
      versionLabel
        ? `<tr><td style="padding:4px 8px;color:#6b7280;">バージョン影響</td><td style="padding:4px 8px;">${escapeHtml(versionLabel)}</td></tr>`
        : '',
      `<tr><td style="padding:4px 8px;color:#6b7280;">ソース / ID</td><td style="padding:4px 8px;">${escapeHtml(alert.sourceName)} (${escapeHtml(alert.externalId)})</td></tr>`,
      alert.publishedAt
        ? `<tr><td style="padding:4px 8px;color:#6b7280;">公開日時</td><td style="padding:4px 8px;">${escapeHtml(alert.publishedAt)}</td></tr>`
        : '',
    ]
      .filter(Boolean)
      .join('');

    const html = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 680px; margin: 0 auto; color: #1f2937;">
        <div style="border-left: 6px solid ${color}; padding: 16px 20px; background: #ffffff; border: 1px solid #e5e7eb; border-left-width: 6px; border-radius: 6px;">
          <div style="font-size: 12px; font-weight: 700; color: ${color}; margin-bottom: 6px;">
            ${escapeHtml(categoryLabel)} / ${escapeHtml(alert.severity)} ${escapeHtml(statusBadge)}
          </div>
          <h2 style="margin: 0 0 12px 0; font-size: 20px; line-height: 1.4;">${escapeHtml(alert.titleJa)}</h2>
          <table style="width: 100%; border-collapse: collapse; font-size: 14px; margin-bottom: 16px; background: #f9fafb; border-radius: 4px;">
            ${metaRows}
          </table>
          <h3 style="margin: 0 0 6px 0; font-size: 15px;">概要</h3>
          <p style="margin: 0 0 14px 0; line-height: 1.65; white-space: pre-wrap;">${escapeHtml(alert.summaryJa)}</p>
          <h3 style="margin: 0 0 6px 0; font-size: 15px;">${escapeHtml(actionHeading)}</h3>
          <p style="margin: 0 0 16px 0; line-height: 1.65; white-space: pre-wrap;">${escapeHtml(alert.actionOrImpactJa)}</p>
          ${
            alert.url
              ? `<a href="${escapeHtml(alert.url)}" style="display:inline-block;padding:10px 16px;background:${color};color:#ffffff;text-decoration:none;border-radius:4px;font-size:14px;font-weight:600;">公式詳細ページを開く</a>`
              : ''
          }
        </div>
      </div>
    `;

    const text = [
      subject,
      `対象: ${alert.affectedTargets.join(', ') || '不明'}`,
      alert.affectedRegions?.length ? `リージョン: ${alert.affectedRegions.join(', ')}` : '',
      versionLabel ? `バージョン影響: ${versionLabel}` : '',
      `ソース: ${alert.sourceName} (${alert.externalId})`,
      '',
      '【概要】',
      alert.summaryJa,
      '',
      `【${actionHeading}】`,
      alert.actionOrImpactJa,
      '',
      alert.url ? `詳細: ${alert.url}` : '',
    ]
      .filter(Boolean)
      .join('\n');

    return { subject, html, text };
  }

  /**
   * 日次ダイジェスト用の件名・HTML 本文・プレーンテキスト本文を組み立てる
   */
  buildDigestEmail(digest: DigestNotification): { subject: string; html: string; text: string } {
    const subject = `📋 [日次ダイジェスト] ${digest.dateLabel} 脆弱性情報 (${digest.items.length}件)`;

    const cardsHtml =
      digest.items.length === 0
        ? '<p style="color:#6b7280;">本日のダイジェスト対象（MEDIUM / LOW 脆弱性）はありませんでした。</p>'
        : digest.items
            .map((item) => {
              const color = getSeverityColor(item.severity);
              return `
                <div style="border-left: 4px solid ${color}; padding: 12px 14px; margin-bottom: 12px; background: #f9fafb; border-radius: 4px;">
                  <div style="font-size: 12px; font-weight: 700; color: ${color};">
                    [${escapeHtml(item.severity)}] ${escapeHtml(item.affectedTargets.join(', ') || '対象技術')} (${escapeHtml(item.externalId)})
                  </div>
                  <div style="font-size: 16px; font-weight: 600; margin: 4px 0 6px 0;">
                    ${
                      item.url
                        ? `<a href="${escapeHtml(item.url)}" style="color:#111827;text-decoration:none;">${escapeHtml(item.titleJa)}</a>`
                        : escapeHtml(item.titleJa)
                    }
                  </div>
                  <p style="margin: 0 0 6px 0; font-size: 14px; line-height: 1.55;">${escapeHtml(item.summaryJa)}</p>
                  <p style="margin: 0; font-size: 13px; color: #374151;"><strong>推奨対応:</strong> ${escapeHtml(item.actionOrImpactJa)}</p>
                </div>
              `;
            })
            .join('');

    const heartbeatHtml = digest.weeklyHeartbeatSummary
      ? `<div style="margin-top: 20px; padding: 10px 14px; background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 4px; font-size: 13px; color: #065f46;">
           💚 <strong>週次稼働サマリー:</strong> ${escapeHtml(digest.weeklyHeartbeatSummary)}
         </div>`
      : '';

    const html = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 720px; margin: 0 auto; color: #1f2937;">
        <h2 style="margin: 0 0 16px 0; font-size: 20px;">📋 日次脆弱性ダイジェスト (${escapeHtml(digest.dateLabel)})</h2>
        ${cardsHtml}
        ${heartbeatHtml}
      </div>
    `;

    const textItems = digest.items
      .map(
        (item, i) =>
          `${i + 1}. [${item.severity}] ${item.titleJa} (${item.affectedTargets.join(', ')})\n   概要: ${item.summaryJa}\n   対応: ${item.actionOrImpactJa}\n   URL: ${item.url}`,
      )
      .join('\n\n');

    const text = [
      subject,
      '',
      textItems || '本日のダイジェスト対象はありませんでした。',
      digest.weeklyHeartbeatSummary ? `\n週次稼働サマリー: ${digest.weeklyHeartbeatSummary}` : '',
    ]
      .filter(Boolean)
      .join('\n');

    return { subject, html, text };
  }

  /**
   * Resend REST API へメール送信リクエストを送出する
   */
  private async sendEmail(subject: string, html: string, text: string): Promise<void> {
    // Cloudflare Workers ランタイムの `Illegal invocation` 回避のためローカル変数へ取り出して呼ぶ
    const fetchFn = this.fetchFn;
    const res = await fetchFn(EXTERNAL_URLS.RESEND_EMAILS_API, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.options.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: this.options.from,
        to: this.options.to,
        subject,
        html,
        text,
      }),
    });

    if (!res.ok) {
      const body = await res.text();
      throw new Error(`Resend API failed (${res.status}): ${body}`);
    }
  }
}
