export type AlertCategory = 'VULNERABILITY' | 'AZURE_OUTAGE' | 'M365_OUTAGE';

export type AlertSource =
  | 'GHSA'
  | 'OSV'
  | 'JVN'
  | 'AZURE_STATUS'
  | 'AZURE_DEVOPS'
  | 'M365_PUBLIC'
  | 'M365_GRAPH';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
export type ActionableSeverity = Exclude<Severity, 'NONE'>;

export type VersionImpact = 'AFFECTED' | 'POSSIBLY_AFFECTED' | 'NOT_AFFECTED' | 'UNKNOWN';

export type IncidentStatus =
  | 'INVESTIGATING'
  | 'IDENTIFIED'
  | 'MITIGATING'
  | 'RESOLVED'
  | 'UNKNOWN';

export type NotificationStatus =
  | 'SKIPPED'
  | 'PENDING_IMMEDIATE'
  | 'PENDING_DIGEST'
  | 'SENT'
  | 'FAILED';

export type JobType = 'CLOUD_OUTAGE' | 'VULNERABILITY' | 'DIGEST';
export type JobStatus = 'SUCCESS' | 'PARTIAL_ERROR' | 'FAILED';

export interface Env {
  DB: D1Database;

  // Vars (wrangler.toml)
  NOTIFY_CHANNELS?: string;
  GEMINI_MODEL?: string;
  MAX_VULN_ANALYZE_PER_RUN?: string;
  ENABLE_WEEKLY_HEARTBEAT?: string;
  EMAIL_FROM?: string;
  EMAIL_TO?: string;

  // Secrets (wrangler secret put / .dev.vars)
  GEMINI_API_KEY: string;
  ADMIN_API_TOKEN: string;
  SLACK_WEBHOOK_URL?: string;
  RESEND_API_KEY?: string;
  GITHUB_TOKEN?: string;
  M365_TENANT_ID?: string;
  M365_CLIENT_ID?: string;
  M365_CLIENT_SECRET?: string;
}

export interface RawCollectedItem {
  category: AlertCategory;
  source: AlertSource;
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

export interface AlertRecord {
  id: number;
  category: AlertCategory;
  source: AlertSource;
  external_id: string;
  content_hash: string;
  raw_title: string;
  raw_url: string;
  published_at: string | null;
  updated_at: string | null;
  is_relevant: number;
  severity: Severity;
  version_impact: VersionImpact | null;
  incident_status: IncidentStatus | null;
  affected_stacks: string;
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

export interface CollectorStateRecord {
  source: AlertSource;
  etag: string | null;
  last_modified: string | null;
  last_fetched_at: string;
}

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
