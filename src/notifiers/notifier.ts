import type { ActionableSeverity, AlertCategory, IncidentStatus, VersionImpact } from '../types';

export interface AlertNotification {
  category: AlertCategory;
  severity: ActionableSeverity;
  titleJa: string;
  summaryJa: string;
  actionOrImpactJa: string;
  affectedTargets: string[];
  affectedRegions?: string[];
  incidentStatus?: IncidentStatus;
  versionImpact?: VersionImpact;
  sourceName: string;
  externalId: string;
  url: string;
  publishedAt?: string;
}

export interface DigestNotification {
  dateLabel: string;
  items: AlertNotification[];
  weeklyHeartbeatSummary?: string;
}

export interface SystemNotice {
  level: 'INFO' | 'ERROR';
  title: string;
  message: string;
}

export interface Notifier {
  readonly name: string;
  sendImmediateAlert(alert: AlertNotification): Promise<void>;
  sendDigest(digest: DigestNotification): Promise<void>;
  sendSystemNotice(notice: SystemNotice): Promise<void>;
}

export function getSeverityColor(severity: ActionableSeverity, incidentStatus?: IncidentStatus): string {
  if (incidentStatus === 'RESOLVED') return '#2ECC71';
  switch (severity) {
    case 'CRITICAL':
      return '#E74C3C';
    case 'HIGH':
      return '#E67E22';
    case 'MEDIUM':
      return '#F1C40F';
    case 'LOW':
      return '#3498DB';
  }
}

export function getCategoryLabel(category: AlertCategory): string {
  switch (category) {
    case 'VULNERABILITY':
      return '脆弱性・セキュリティ';
    case 'AZURE_OUTAGE':
      return 'Azure 障害';
    case 'M365_OUTAGE':
      return 'Microsoft 365 障害';
  }
}

export function getSeverityEmoji(severity: ActionableSeverity, incidentStatus?: IncidentStatus): string {
  if (incidentStatus === 'RESOLVED') return '✅';
  switch (severity) {
    case 'CRITICAL':
      return '🚨';
    case 'HIGH':
      return '⚠️';
    case 'MEDIUM':
      return '🟡';
    case 'LOW':
      return 'ℹ️';
  }
}

export function getVersionImpactLabel(impact?: VersionImpact): string | null {
  switch (impact) {
    case 'AFFECTED':
      return '利用バージョン該当';
    case 'POSSIBLY_AFFECTED':
      return '影響の可能性あり（要確認）';
    case 'UNKNOWN':
      return 'バージョン影響不明';
    case 'NOT_AFFECTED':
      return '影響なし';
    default:
      return null;
  }
}

/**
 * 複数の通知チャネル（例: Slack + Email）へ並列送信するコンポジット実装
 */
export class CompositeNotifier implements Notifier {
  readonly name: string;

  constructor(private readonly notifiers: Notifier[]) {
    this.name = notifiers.map((n) => n.name).join('+');
  }

  async sendImmediateAlert(alert: AlertNotification): Promise<void> {
    await this.dispatchAll((n) => n.sendImmediateAlert(alert));
  }

  async sendDigest(digest: DigestNotification): Promise<void> {
    await this.dispatchAll((n) => n.sendDigest(digest));
  }

  async sendSystemNotice(notice: SystemNotice): Promise<void> {
    await this.dispatchAll((n) => n.sendSystemNotice(notice));
  }

  private async dispatchAll(fn: (notifier: Notifier) => Promise<void>): Promise<void> {
    const results = await Promise.allSettled(this.notifiers.map((n) => fn(n)));
    const errors: string[] = [];
    results.forEach((r, idx) => {
      if (r.status === 'rejected') {
        const target = this.notifiers[idx]?.name ?? `notifier#${idx}`;
        errors.push(`${target}: ${r.reason instanceof Error ? r.reason.message : String(r.reason)}`);
      }
    });
    if (errors.length > 0) {
      throw new Error(`Notification partial/full failure: ${errors.join(' | ')}`);
    }
  }
}

/**
 * dryRun テスト用の無操作 Notifier
 */
export class NoopNotifier implements Notifier {
  readonly name = 'noop';
  async sendImmediateAlert(_alert: AlertNotification): Promise<void> {}
  async sendDigest(_digest: DigestNotification): Promise<void> {}
  async sendSystemNotice(_notice: SystemNotice): Promise<void> {}
}
