/**
 * Cloudflare D1 データベースへのアクセスを担うリポジトリ群。
 *
 * - `AlertRepository`: 検知アラートの重複排除・ステータス更新・日次ダイジェストキュー管理
 * - `JobRunRepository`: 定期ジョブの実行履歴・死活監視・週次サマリー集計
 * - `CollectorStateRepository`: フィード取得時の ETag / Last-Modified キャッシュ管理
 */
import { JOB_LIMITS } from '../config/constants';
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

/** `AlertRepository#upsertAlert` への入力データ */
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

/**
 * `alerts` テーブル用リポジトリ
 */
export class AlertRepository {
  constructor(private readonly db: D1Database) {}

  /**
   * ソース名と外部 ID の組み合わせで既存アラートを検索する（重複排除・更新検知用）
   */
  async findBySourceAndExternalId(
    source: AlertSource,
    externalId: string,
  ): Promise<AlertRecord | null> {
    return this.db
      .prepare('SELECT * FROM alerts WHERE source = ? AND external_id = ? LIMIT 1')
      .bind(source, externalId)
      .first<AlertRecord>();
  }

  /**
   * アラートを新規挿入または `(source, external_id)` の一意制約に基づき更新する。
   * `notified_at` は新規値が null の場合に既存の通知日時を保持する（`COALESCE`）。
   */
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

  /**
   * コンテンツ差分がなく再分析をスキップしたレコードの最終確認日時だけを更新する
   */
  async touchLastChecked(source: AlertSource, externalId: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE alerts SET last_checked_at = datetime('now') WHERE source = ? AND external_id = ?`,
      )
      .bind(source, externalId)
      .run();
  }

  /**
   * 日次ダイジェスト送信待ち（`PENDING_DIGEST`）の有効アラートを重要度の高い順に取得する
   */
  async listPendingDigest(limit: number = JOB_LIMITS.DIGEST_MAX_ITEMS): Promise<AlertRecord[]> {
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

  /**
   * 指定 ID 群の通知ステータスを一括で `SENT` に更新する（日次ダイジェスト送信完了後に使用）
   */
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

  /**
   * 単一アラートの通知ステータスを更新する（`SENT` の場合のみ `notified_at` を現在時刻へ更新）
   */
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

  /**
   * 指定ソースで現在「通知済み・未復旧」となっているクラウド障害一覧を取得する。
   * Azure DevOps が healthy へ復帰した際の自動復旧通知の検知に使用する。
   */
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

/**
 * `job_runs` テーブル用リポジトリ
 */
export class JobRunRepository {
  constructor(private readonly db: D1Database) {}

  /**
   * ジョブ開始レコードを挿入し、採番された実行 ID を返す
   */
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

  /**
   * ジョブ終了時の件数・ステータス・エラーメッセージを記録する
   */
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

  /**
   * 指定ジョブ種別の直近実行履歴を新しい順に取得する（連続失敗検知等に使用）
   */
  async getRecentRuns(
    jobType: JobType,
    limit: number = JOB_LIMITS.DEFAULT_RECENT_RUNS_LIMIT,
  ): Promise<JobRunRecord[]> {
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

  /**
   * 全ジョブ種別の最新実行レコードを並列取得する（`/health` レスポンス用）
   */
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

  /**
   * 直近 7 日間の全ジョブ稼働実績を集計する（月曜ハートビート通知用）
   */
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

/**
 * `collector_state` テーブル用リポジトリ（RSS / API の条件付き取得キャッシュ管理）
 */
export class CollectorStateRepository {
  constructor(private readonly db: D1Database) {}

  /** 指定ソースの前回取得状態（ETag / Last-Modified）を取得する */
  async get(source: AlertSource): Promise<CollectorStateRecord | null> {
    return this.db
      .prepare('SELECT * FROM collector_state WHERE source = ? LIMIT 1')
      .bind(source)
      .first<CollectorStateRecord>();
  }

  /** 指定ソースの取得状態と最終取得時刻を upsert する */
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
