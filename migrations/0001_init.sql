-- 1. 検知アラート（既読管理・障害ステータス管理・ダイジェストキュー兼任）
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  category TEXT NOT NULL CHECK (category IN ('VULNERABILITY', 'AZURE_OUTAGE', 'M365_OUTAGE')),
  source TEXT NOT NULL,
  external_id TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  raw_title TEXT NOT NULL,
  raw_url TEXT NOT NULL,
  published_at TEXT,
  updated_at TEXT,

  -- AI分析結果
  is_relevant INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT 'NONE'
    CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE')),
  version_impact TEXT,
  incident_status TEXT,
  affected_stacks TEXT NOT NULL DEFAULT '[]',
  affected_regions TEXT NOT NULL DEFAULT '[]',
  title_ja TEXT,
  summary_ja TEXT,
  action_or_impact_ja TEXT,
  ai_reason_ja TEXT,
  ai_raw_json TEXT,

  -- 通知管理
  notification_status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK (notification_status IN ('SKIPPED', 'PENDING_IMMEDIATE', 'PENDING_DIGEST', 'SENT', 'FAILED')),
  notified_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_checked_at TEXT NOT NULL DEFAULT (datetime('now')),

  UNIQUE (source, external_id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_digest
  ON alerts (notification_status, category, created_at);

CREATE INDEX IF NOT EXISTS idx_alerts_outage
  ON alerts (category, incident_status);

-- 2. ジョブ実行ログ（死活監視・連続失敗検知用）
CREATE TABLE IF NOT EXISTS job_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_type TEXT NOT NULL CHECK (job_type IN ('CLOUD_OUTAGE', 'VULNERABILITY', 'DIGEST')),
  status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'PARTIAL_ERROR', 'FAILED')),
  fetched_count INTEGER NOT NULL DEFAULT 0,
  analyzed_count INTEGER NOT NULL DEFAULT 0,
  notified_count INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_job_runs_recent
  ON job_runs (job_type, started_at DESC);

-- 3. コレクター状態管理（ETag / 最終取得時刻キャッシュ）
CREATE TABLE IF NOT EXISTS collector_state (
  source TEXT PRIMARY KEY,
  etag TEXT,
  last_modified TEXT,
  last_fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
);
