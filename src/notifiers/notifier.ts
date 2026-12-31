/**
 * 通知チャネル共通のインターフェース・表示ヘルパー・コンポジット実装。
 *
 * Slack / Email で共通利用する重要度カラー・絵文字・日本語ラベルの変換ロジックを集約する。
 */
import {
  CATEGORY_LABELS,
  NOTIFICATION_COLORS,
  NOTIFICATION_EMOJIS,
  SEVERITY_COLOR_MAP,
  SEVERITY_EMOJI_MAP,
  VERSION_IMPACT_LABELS,
} from '../config/constants';
import type { ActionableSeverity, AlertCategory, IncidentStatus, VersionImpact } from '../types';

/** 即時アラート通知の共通ペイロード */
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

/** 日次ダイジェスト通知の共通ペイロード */
export interface DigestNotification {
  dateLabel: string;
  items: AlertNotification[];
  weeklyHeartbeatSummary?: string;
}

/** システム稼働確認・連続失敗アラート用の共通ペイロード */
export interface SystemNotice {
  level: 'INFO' | 'ERROR';
  title: string;
  message: string;
}

/** 各通知チャネル（Slack / Email / Composite / Noop）が実装する共通契約 */
export interface Notifier {
  readonly name: string;
  sendImmediateAlert(alert: AlertNotification): Promise<void>;
  sendDigest(digest: DigestNotification): Promise<void>;
  sendSystemNotice(notice: SystemNotice): Promise<void>;
}

/**
 * 重要度および障害ステータスに対応するアクセントカラー（HEX）を返す。
 * 復旧通知（`RESOLVED`）は重要度に関わらず緑色を優先する。
 */
export function getSeverityColor(
  severity: ActionableSeverity,
  incidentStatus?: IncidentStatus,
): string {
  if (incidentStatus === 'RESOLVED') return NOTIFICATION_COLORS.RESOLVED;
  return SEVERITY_COLOR_MAP[severity];
}

/** アラートカテゴリを日本語表示ラベルへ変換する */
export function getCategoryLabel(category: AlertCategory): string {
  return CATEGORY_LABELS[category];
}

/** 重要度および障害ステータスに対応する絵文字を返す */
export function getSeverityEmoji(
  severity: ActionableSeverity,
  incidentStatus?: IncidentStatus,
): string {
  if (incidentStatus === 'RESOLVED') return NOTIFICATION_EMOJIS.RESOLVED;
  return SEVERITY_EMOJI_MAP[severity];
}

/** バージョン影響評価を日本語表示ラベルへ変換する（未指定時は null） */
export function getVersionImpactLabel(impact?: VersionImpact): string | null {
  if (!impact) return null;
  return VERSION_IMPACT_LABELS[impact] ?? null;
}

/**
 * 複数の通知チャネル（例: Slack + Email）へ並列送信するコンポジット実装。
 * `Promise.allSettled` を使うことで、片方が失敗しても残りのチャネルへの送信は完了させる。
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
