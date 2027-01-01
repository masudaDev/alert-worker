/**
 * アプリケーション全体で共有するドメイン型・環境バインディング型・DB レコード型定義。
 */

/** アラートの種別（脆弱性 / Azure 障害 / Microsoft 365 障害） */
export type AlertCategory = 'VULNERABILITY' | 'AZURE_OUTAGE' | 'M365_OUTAGE';

/** 情報収集元（コレクター）の識別子 */
export type AlertSource =
  | 'GHSA'
  | 'OSV'
  | 'JVN'
  | 'AZURE_STATUS'
  | 'AZURE_DEVOPS'
  | 'M365_PUBLIC'
  | 'M365_GRAPH';

/** AI が評価する重要度（NONE は対象外・影響なしを意味する） */
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';

/** 通知対象となる実効重要度（NONE を除外） */
export type ActionableSeverity = Exclude<Severity, 'NONE'>;

/** 脆弱性の利用バージョンへの影響評価結果 */
export type VersionImpact = 'AFFECTED' | 'POSSIBLY_AFFECTED' | 'NOT_AFFECTED' | 'UNKNOWN';

/** クラウド障害インシデントの進行ステータス */
export type IncidentStatus =
  | 'INVESTIGATING'
  | 'IDENTIFIED'
  | 'MITIGATING'
  | 'RESOLVED'
  | 'UNKNOWN';

/** アラートの通知処理ステータス */
export type NotificationStatus =
  | 'SKIPPED'
  | 'PENDING_IMMEDIATE'
  | 'PENDING_DIGEST'
  | 'SENT'
  | 'FAILED';

/** 定期ジョブ種別 */
export type JobType = 'CLOUD_OUTAGE' | 'VULNERABILITY' | 'DIGEST';

/** 定期ジョブの実行結果ステータス */
export type JobStatus = 'SUCCESS' | 'PARTIAL_ERROR' | 'FAILED';

/**
 * Cloudflare Workers のバインディングおよび環境変数 / Secrets 定義
 */
export interface Env {
  /** Cloudflare D1 データベースバインディング */
  DB: D1Database;

  // --- Vars (wrangler.toml [vars]) ---
  /** 通知チャネル（例: "slack" / "email" / "slack,email"） */
  NOTIFY_CHANNELS?: string;
  /** 使用する Gemini モデル ID */
  GEMINI_MODEL?: string;
  /** 1回の脆弱性チェックで Gemini 分析にかける上限件数 */
  MAX_VULN_ANALYZE_PER_RUN?: string;
  /** 毎週月曜の稼働ハートビート送信フラグ ("true" | "false") */
  ENABLE_WEEKLY_HEARTBEAT?: string;
  /** メール送信元アドレス (Resend) */
  EMAIL_FROM?: string;
  /** メール送信先アドレス（カンマ区切りで複数可。Secrets で設定推奨） */
  EMAIL_TO?: string;

  // --- Secrets (wrangler secret put / .dev.vars) ---
  /** Google Gemini API キー */
  GEMINI_API_KEY: string;
  /** 管理用 HTTP API の Bearer 認証トークン */
  ADMIN_API_TOKEN: string;
  /** Slack Incoming Webhook URL（NOTIFY_CHANNELS に slack を含む場合必須） */
  SLACK_WEBHOOK_URL?: string;
  /** Resend API キー（NOTIFY_CHANNELS に email を含む場合必須） */
  RESEND_API_KEY?: string;
  /** GitHub API レート制限緩和用トークン（推奨・Public Read のみ） */
  GITHUB_TOKEN?: string;
  /** Microsoft Graph API 用 Entra ID テナント ID（任意） */
  M365_TENANT_ID?: string;
  /** Microsoft Graph API 用クライアント ID（任意） */
  M365_CLIENT_ID?: string;
  /** Microsoft Graph API 用クライアントシークレット（任意） */
  M365_CLIENT_SECRET?: string;
}

/**
 * コレクターが外部ソースから収集・1次フィルタした生アイテム
 */
export interface RawCollectedItem {
  category: AlertCategory;
  source: AlertSource;
  /** ソース内で一意となる識別子（CVE ID / インシデント ID 等） */
  externalId: string;
  title: string;
  url: string;
  description: string;
  publishedAt?: string;
  updatedAt?: string;
  /** 1次フィルタでマッチした監視対象名のヒント */
  matchedHints: string[];
  /** ソース固有の追加メタデータ（CVSS・影響パッケージ・ステータス等） */
  metadata?: Record<string, unknown>;
}

/**
 * Gemini Structured Outputs から返却される脆弱性分析結果
 */
export interface VulnerabilityAnalysisResult {
  is_relevant: boolean;
  affected_stacks: string[];
  version_impact: VersionImpact;
  severity: Severity;
  title_ja: string;
  summary_ja: string;
  recommended_action_ja: string;
  reason_ja: string;
}

/**
 * Gemini Structured Outputs から返却されるクラウド障害分析結果
 */
export interface CloudOutageAnalysisResult {
  platform: 'AZURE' | 'M365';
  is_relevant: boolean;
  affected_services: string[];
  affected_regions: string[];
  incident_status: IncidentStatus;
  severity: ActionableSeverity;
  title_ja: string;
  summary_ja: string;
  impact_ja: string;
  reason_ja: string;
}

/** D1 `alerts` テーブルの1レコード */
export interface AlertRecord {
  id: number;
  category: AlertCategory;
  source: AlertSource;
  external_id: string;
  /** タイトル＋本文の SHA-256 ハッシュ（変更検知・再分析スキップに使用） */
  content_hash: string;
  raw_title: string;
  raw_url: string;
  published_at: string | null;
  updated_at: string | null;
  /** SQLite の真偽値（1: 対象, 0: 対象外） */
  is_relevant: number;
  severity: Severity;
  version_impact: VersionImpact | null;
  incident_status: IncidentStatus | null;
  /** 影響スタック／サービス名の JSON 配列文字列 */
  affected_stacks: string;
  /** 影響リージョン名の JSON 配列文字列 */
  affected_regions: string;
  title_ja: string | null;
  summary_ja: string | null;
  action_or_impact_ja: string | null;
  ai_reason_ja: string | null;
  ai_raw_json: string | null;
  notification_status: NotificationStatus;
  notified_at: string | null;
  created_at: string;
  last_checked_at: string;
}

/** D1 `job_runs` テーブルの1レコード */
export interface JobRunRecord {
  id: number;
  job_type: JobType;
  status: JobStatus;
  fetched_count: number;
  analyzed_count: number;
  notified_count: number;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
}

/** D1 `collector_state` テーブルの1レコード（ETag / Last-Modified キャッシュ） */
export interface CollectorStateRecord {
  source: AlertSource;
  etag: string | null;
  last_modified: string | null;
  last_fetched_at: string;
}

/** 各ジョブ関数の戻り値サマリー（管理 API レスポンス兼テスト検証用） */
export interface JobExecutionSummary {
  jobType: JobType;
  status: JobStatus;
  dryRun: boolean;
  fetchedCount: number;
  candidateCount: number;
  analyzedCount: number;
  notifiedCount: number;
  queuedForDigestCount: number;
  errors: string[];
}
