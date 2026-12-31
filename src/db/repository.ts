import type {
  AlertCategory,
  AlertRecord,
  AlertSource,
  CollectorStateRecord,
  IncidentStatus,
  JobRunRecord,
  JobStatus,
  JobType,
  NotificationStatus,
  Severity,
  VersionImpact,
} from '../types';

export interface UpsertAlertInput {
  category: AlertCategory;
  source: AlertSource;
  externalId: string;
  contentHash: string;
  rawTitle: string;
  rawUrl: string;
  publishedAt?: string;
  updatedAt?: string;
  isRelevant: boolean;
  severity: Severity;
  versionImpact?: VersionImpact | null;
  incidentStatus?: IncidentStatus | null;
  affectedStacks: string[];
  affectedRegions: string[];
  titleJa?: string;
  summaryJa?: string;
  actionOrImpactJa?: string;
  aiReasonJa?: string;
  aiRawJson?: string;
  notificationStatus: NotificationStatus;
  notifiedAt?: string | null;
}

export class AlertRepository {
  constructor(private readonly db: D1Database) {}

  async findBySourceAndExternalId(
    source: AlertSource,
    externalId: string,
  ): Promise<AlertRecord | null> {
    return this.db
      .prepare('SELECT * FROM alerts WHERE source = ? AND external_id = ? LIMIT 1')
      .bind(source, externalId)
      .first<AlertRecord>();
  }

  async upsertAlert(input: UpsertAlertInput): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO alerts (
          category, source, external_id, content_hash, raw_title, raw_url,
          published_at, updated_at, is_relevant, severity, version_impact,
          incident_status, affected_stacks, affected_regions,
          title_ja, summary_ja, action_or_impact_ja, ai_reason_ja, ai_raw_json,
          notification_status, notified_at, last_checked_at
        ) VALUES (
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, datetime('now')
        )
        ON CONFLICT(source, external_id) DO UPDATE SET
          content_hash = excluded.content_hash,
          raw_title = excluded.raw_title,
          raw_url = excluded.raw_url,
          updated_at = excluded.updated_at,
          is_relevant = excluded.is_relevant,
          severity = excluded.severity,
          version_impact = excluded.version_impact,
          incident_status = excluded.incident_status,
          affected_stacks = excluded.affected_stacks,
          affected_regions = excluded.affected_regions,
          title_ja = excluded.title_ja,
          summary_ja = excluded.summary_ja,
          action_or_impact_ja = excluded.action_or_impact_ja,
          ai_reason_ja = excluded.ai_reason_ja,
          ai_raw_json = excluded.ai_raw_json,
          notification_status = excluded.notification_status,
          notified_at = COALESCE(excluded.notified_at, alerts.notified_at),
          last_checked_at = datetime('now')`,
      )
      .bind(
        input.category,
        input.source,
        input.externalId,
        input.contentHash,
        input.rawTitle,
        input.rawUrl,
        input.publishedAt ?? null,
        input.updatedAt ?? null,
        input.isRelevant ? 1 : 0,
        input.severity,
        input.versionImpact ?? null,
        input.incidentStatus ?? null,
        JSON.stringify(input.affectedStacks),
        JSON.stringify(input.affectedRegions),
        input.titleJa ?? null,
        input.summaryJa ?? null,
        input.actionOrImpactJa ?? null,
        input.aiReasonJa ?? null,
        input.aiRawJson ?? null,
        input.notificationStatus,
        input.notifiedAt ?? null,
      )
      .run();
  }

  async touchLastChecked(source: AlertSource, externalId: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE alerts SET last_checked_at = datetime('now') WHERE source = ? AND external_id = ?`,
      )
      .bind(source, externalId)
      .run();
  }

  async listPendingDigest(limit = 50): Promise<AlertRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM alerts
         WHERE notification_status = 'PENDING_DIGEST' AND is_relevant = 1
         ORDER BY
           CASE severity
             WHEN 'CRITICAL' THEN 1
             WHEN 'HIGH' THEN 2
             WHEN 'MEDIUM' THEN 3
             WHEN 'LOW' THEN 4
             ELSE 5
           END ASC,
           created_at ASC
         LIMIT ?`,
      )
      .bind(limit)
      .all<AlertRecord>();

    return result.results;
  }

  async markAlertsSent(ids: number[]): Promise<void> {
    if (ids.length === 0) return;
    const placeholders = ids.map(() => '?').join(', ');
    await this.db
      .prepare(
        `UPDATE alerts
         SET notification_status = 'SENT', notified_at = datetime('now')
         WHERE id IN (${placeholders})`,
      )
      .bind(...ids)
      .run();
  }

  async markNotificationStatus(
    source: AlertSource,
    externalId: string,
    status: NotificationStatus,
  ): Promise<void> {
    const notifiedExpr = status === 'SENT' ? "datetime('now')" : 'notified_at';
    await this.db
      .prepare(
        `UPDATE alerts
         SET notification_status = ?, notified_at = ${notifiedExpr}
         WHERE source = ? AND external_id = ?`,
      )
      .bind(status, source, externalId)
      .run();
  }

  async listActiveOutagesBySource(source: AlertSource): Promise<AlertRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM alerts
         WHERE source = ?
           AND category IN ('AZURE_OUTAGE', 'M365_OUTAGE')
           AND notification_status = 'SENT'
           AND (incident_status IS NULL OR incident_status != 'RESOLVED')`,
      )
      .bind(source)
      .all<AlertRecord>();

    return result.results;
  }
}

export class JobRunRepository {
  constructor(private readonly db: D1Database) {}

  async startRun(jobType: JobType): Promise<number> {
    const result = await this.db
      .prepare(
        `INSERT INTO job_runs (job_type, status, started_at)
         VALUES (?, 'SUCCESS', datetime('now'))`,
      )
      .bind(jobType)
      .run();

    return Number(result.meta.last_row_id);
  }

  async finishRun(
    id: number,
    data: {
      status: JobStatus;
      fetchedCount: number;
      analyzedCount: number;
      notifiedCount: number;
      errorMessage?: string;
    },
  ): Promise<void> {
    await this.db
      .prepare(
        `UPDATE job_runs
         SET status = ?, fetched_count = ?, analyzed_count = ?, notified_count = ?,
             error_message = ?, finished_at = datetime('now')
         WHERE id = ?`,
      )
      .bind(
        data.status,
        data.fetchedCount,
        data.analyzedCount,
        data.notifiedCount,
        data.errorMessage ?? null,
        id,
      )
      .run();
  }

  async getRecentRuns(jobType: JobType, limit = 5): Promise<JobRunRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM job_runs
         WHERE job_type = ?
         ORDER BY id DESC
         LIMIT ?`,
      )
      .bind(jobType, limit)
      .all<JobRunRecord>();
    return result.results;
  }

  async getLatestByAllJobTypes(): Promise<Record<JobType, JobRunRecord | null>> {
    const [outage, vuln, digest] = await Promise.all([
      this.getRecentRuns('CLOUD_OUTAGE', 1),
      this.getRecentRuns('VULNERABILITY', 1),
      this.getRecentRuns('DIGEST', 1),
    ]);
    return {
      CLOUD_OUTAGE: outage[0] ?? null,
      VULNERABILITY: vuln[0] ?? null,
      DIGEST: digest[0] ?? null,
    };
  }

  async getWeeklySummary(): Promise<{
    totalRuns: number;
    errorRuns: number;
    totalNotified: number;
  }> {
    const row = await this.db
      .prepare(
        `SELECT
           COUNT(*) AS total_runs,
           SUM(CASE WHEN status != 'SUCCESS' THEN 1 ELSE 0 END) AS error_runs,
           COALESCE(SUM(notified_count), 0) AS total_notified
         FROM job_runs
         WHERE started_at >= datetime('now', '-7 days')`,
      )
      .first<{ total_runs: number; error_runs: number | null; total_notified: number | null }>();

    return {
      totalRuns: Number(row?.total_runs ?? 0),
      errorRuns: Number(row?.error_runs ?? 0),
      totalNotified: Number(row?.total_notified ?? 0),
    };
  }
}

export class CollectorStateRepository {
  constructor(private readonly db: D1Database) {}

  async get(source: AlertSource): Promise<CollectorStateRecord | null> {
    return this.db
      .prepare('SELECT * FROM collector_state WHERE source = ? LIMIT 1')
      .bind(source)
      .first<CollectorStateRecord>();
  }

  async save(source: AlertSource, etag?: string | null, lastModified?: string | null): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO collector_state (source, etag, last_modified, last_fetched_at)
         VALUES (?, ?, ?, datetime('now'))
         ON CONFLICT(source) DO UPDATE SET
           etag = excluded.etag,
           last_modified = excluded.last_modified,
           last_fetched_at = datetime('now')`,
      )
      .bind(source, etag ?? null, lastModified ?? null)
      .run();
  }
}
