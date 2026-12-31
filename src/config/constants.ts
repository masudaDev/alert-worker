/**
 * アプリケーション全体で共有する定数定義モジュール。
 *
 * - 外部 API / フィードのエンドポイント URL
 * - Cron スケジュール・管理用 HTTP API パス
 * - Cloudflare Workers 無料枠（サブリクエスト数・CPU 時間）を考慮した各種制限値
 * - 通知チャネル（Slack / Email）の色・絵文字・ラベル・文字数上限
 *
 * ※ 監視対象となる技術スタックやクラウドサービスの一覧は
 *    `src/config/tech-stack.ts` にて別途管理している。
 */
import type {
  ActionableSeverity,
  AlertCategory,
  JobType,
  Severity,
  VersionImpact,
} from '../types';

/** アプリケーション共通のメタ情報・デフォルト設定 */
export const APP_CONSTANTS = {
  /** 外部 API / RSS フィード取得時に付与する User-Agent */
  USER_AGENT: 'alert-worker/1.0',
  /** NOTIFY_CHANNELS 未設定時のフォールバック通知チャネル */
  DEFAULT_NOTIFY_CHANNEL: 'slack',
  /** ENABLE_WEEKLY_HEARTBEAT 未設定時のデフォルト値 */
  DEFAULT_ENABLE_WEEKLY_HEARTBEAT: 'true',
} as const;

/**
 * Cloudflare Workers Cron Triggers のスケジュール式（wrangler.toml の crons と一致させること）
 */
export const CRON_SCHEDULES = {
  /** 10分おき: Azure / Azure DevOps / Microsoft 365 障害監視 */
  CLOUD_OUTAGE: '*/10 * * * *',
  /** 3時間おき: 脆弱性・緊急アップデート監視 */
  VULNERABILITY: '0 */3 * * *',
  /** 毎日 09:00 JST (00:00 UTC): 日次ダイジェスト & 月曜ハートビート */
  DAILY_DIGEST: '0 0 * * *',
} as const;

/** 管理用 HTTP API（fetch ハンドラ）のエンドポイントパス */
export const API_PATHS = {
  HEALTH: '/health',
  TRIGGER_OUTAGE: '/trigger/outage',
  TRIGGER_VULNERABILITY: '/trigger/vulnerability',
  TRIGGER_DIGEST: '/trigger/digest',
  TRIGGER_TEST_NOTIFY: '/trigger/test-notify',
} as const;

/** 外部サービス・データソースの API / RSS / Web 画面 URL */
export const EXTERNAL_URLS = {
  /** Google Gemini API ベース URL */
  GEMINI_API_BASE: 'https://generativelanguage.googleapis.com/v1beta/models',
  /** Resend メール送信 API */
  RESEND_EMAILS_API: 'https://api.resend.com/emails',

  /** GitHub Advisory Database (GHSA) REST API */
  GHSA_ADVISORIES_API: 'https://api.github.com/advisories',
  /** OSV.dev バッチ照会 API */
  OSV_QUERY_BATCH_API: 'https://api.osv.dev/v1/querybatch',
  /** OSV.dev 脆弱性詳細 API ベース URL */
  OSV_VULN_DETAIL_API_BASE: 'https://api.osv.dev/v1/vulns',
  /** OSV.dev 脆弱性詳細 Web ページベース URL（公式参照リンクがない場合のフォールバック） */
  OSV_WEB_VULN_BASE: 'https://osv.dev/vulnerability',
  /** JVN RSS 1.0 (RDF) フィード */
  JVN_RDF_FEED: 'https://jvn.jp/rss/jvn.rdf',

  /** Microsoft Azure Status RSS フィード */
  AZURE_STATUS_RSS_FEED: 'https://azurestatuscdn.azureedge.net/en-us/status/feed/',
  /** Microsoft Azure Status Web ページ */
  AZURE_STATUS_WEB: 'https://azure.status.microsoft/en-us/status',
  /** Azure DevOps Status API */
  AZURE_DEVOPS_STATUS_API:
    'https://status.dev.azure.com/_apis/status/health?api-version=7.1-preview.1',
  /** Azure DevOps Status Web ページ */
  AZURE_DEVOPS_STATUS_WEB: 'https://status.dev.azure.com/',

  /** Microsoft 365 認証不要パブリックステータスフィード */
  M365_PUBLIC_FEED: 'https://status.cloud.microsoft/api/feed/mac',
  /** Microsoft 365 パブリックステータス Web ページ */
  M365_PUBLIC_WEB: 'https://status.cloud.microsoft/',
  /** Microsoft Graph Service Health API（直近更新30件） */
  M365_GRAPH_ISSUES_API:
    'https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/issues?$orderby=lastModifiedDateTime%20desc&$top=30',
  /** Microsoft Graph OAuth2 クライアント資格情報スコープ */
  M365_GRAPH_SCOPE: 'https://graph.microsoft.com/.default',
  /** Microsoft 365 管理センター サービス正常性ページ */
  M365_ADMIN_SERVICE_HEALTH_WEB: 'https://admin.microsoft.com/#/servicehealth',
  /** Microsoft Entra ID OAuth2 ベース URL */
  ENTRA_LOGIN_BASE: 'https://login.microsoftonline.com',
} as const;

/** Gemini API 呼び出し時のデフォルトパラメータ */
export const GEMINI_CONFIG = {
  /** 環境変数 GEMINI_MODEL 未指定時のデフォルトモデル */
  DEFAULT_MODEL: 'gemini-3.5-flash-lite',
  /** 判定ブレを抑えるための低い温度パラメータ */
  TEMPERATURE: 0.1,
  /** プロンプトに含める本文の最大文字数（トークン上限・コスト保護） */
  MAX_PROMPT_DESCRIPTION_LENGTH: 8000,
} as const;

/** 各コレクターの取得上限・フィルタ設定 */
export const COLLECTOR_CONFIG = {
  /** GitHub REST API バージョンヘッダ */
  GHSA_API_VERSION: '2022-11-28',
  /** GHSA で監視するパッケージエコシステム */
  GHSA_TARGET_ECOSYSTEMS: ['maven', 'npm'] as const,
  /** GHSA 1リクエストあたりの取得件数 */
  GHSA_PER_PAGE: 50,
  /** OSV 詳細 API 取得の最大件数（Workers 無料枠のサブリクエスト制限保護） */
  OSV_MAX_DETAIL_FETCHES: 8,
  /** OSV で詳細取得対象とする直近更新日数 */
  OSV_RECENT_WINDOW_DAYS: 30,
  /** OSV 影響パッケージ要約の最大表示件数 */
  OSV_MAX_AFFECTED_SUMMARY: 10,
  /** HTTP エラーレスポンス本文をログに含める最大文字数 */
  ERROR_SNIPPET_MAX_LENGTH: 200,
} as const;

/** 定期ジョブおよび DB クエリの動作上限値 */
export const JOB_LIMITS = {
  /** 1回の障害監視ジョブで Gemini 分析にかける最大件数 */
  MAX_OUTAGE_ANALYZE_PER_RUN: 10,
  /** 1回の脆弱性監視ジョブで Gemini 分析にかけるデフォルト最大件数 */
  DEFAULT_MAX_VULN_ANALYZE_PER_RUN: 10,
  /** 日次ダイジェストで1回に取得する最大件数 */
  DIGEST_MAX_ITEMS: 50,
  /** job_runs.error_message に保存する最大文字数 */
  ERROR_LOG_MAX_LENGTH: 2000,
  /** 直近ジョブ実行履歴取得のデフォルト件数 */
  DEFAULT_RECENT_RUNS_LIMIT: 5,
} as const;

/** システムエラー通知などで使う定期ジョブの日本語表示名 */
export const JOB_TYPE_LABELS: Readonly<Record<JobType, string>> = {
  CLOUD_OUTAGE: 'クラウド障害監視ジョブ (Azure/M365)',
  VULNERABILITY: '脆弱性監視ジョブ',
  DIGEST: '日次ダイジェストジョブ',
};

/**
 * 重要度の大小比較用ランク（格上げ判定や通知抑制の比較に使用）
 */
export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

/** 通知 UI（Slack attachment color / HTML メールアクセント色）のカラーコード */
export const NOTIFICATION_COLORS = {
  RESOLVED: '#2ECC71',
  CRITICAL: '#E74C3C',
  HIGH: '#E67E22',
  MEDIUM: '#F1C40F',
  LOW: '#3498DB',
  SYSTEM_ERROR: '#9B59B6',
  SYSTEM_INFO: '#2ECC71',
  DIGEST_ACCENT: '#F1C40F',
} as const;

/** 重要度・システム通知ごとのプレフィックス絵文字 */
export const NOTIFICATION_EMOJIS = {
  RESOLVED: '✅',
  CRITICAL: '🚨',
  HIGH: '⚠️',
  MEDIUM: '🟡',
  LOW: 'ℹ️',
  SYSTEM_ERROR: '🛠️',
  SYSTEM_INFO: '💚',
} as const;

/** 重要度ごとの色マッピング */
export const SEVERITY_COLOR_MAP: Readonly<Record<ActionableSeverity, string>> = {
  CRITICAL: NOTIFICATION_COLORS.CRITICAL,
  HIGH: NOTIFICATION_COLORS.HIGH,
  MEDIUM: NOTIFICATION_COLORS.MEDIUM,
  LOW: NOTIFICATION_COLORS.LOW,
};

/** 重要度ごとの絵文字マッピング */
export const SEVERITY_EMOJI_MAP: Readonly<Record<ActionableSeverity, string>> = {
  CRITICAL: NOTIFICATION_EMOJIS.CRITICAL,
  HIGH: NOTIFICATION_EMOJIS.HIGH,
  MEDIUM: NOTIFICATION_EMOJIS.MEDIUM,
  LOW: NOTIFICATION_EMOJIS.LOW,
};

/** アラートカテゴリの日本語表示ラベル */
export const CATEGORY_LABELS: Readonly<Record<AlertCategory, string>> = {
  VULNERABILITY: '脆弱性・セキュリティ',
  AZURE_OUTAGE: 'Azure 障害',
  M365_OUTAGE: 'Microsoft 365 障害',
};

/** バージョン影響評価の日本語表示ラベル */
export const VERSION_IMPACT_LABELS: Readonly<Record<VersionImpact, string>> = {
  AFFECTED: '利用バージョン該当',
  POSSIBLY_AFFECTED: '影響の可能性あり（要確認）',
  UNKNOWN: 'バージョン影響不明',
  NOT_AFFECTED: '影響なし',
};

/** Slack Block Kit の文字数制限・ブロック数上限対策の定数 */
export const SLACK_LIMITS = {
  /** 日次ダイジェスト1メッセージあたりの最大件数（Block Kit 50ブロック制限対策） */
  DIGEST_CHUNK_SIZE: 10,
  /** 通常ヘッダブロックの最大文字数（Slack 上限150文字に対し余裕を持たせる） */
  HEADER_MAX_LENGTH: 148,
  /** システム通知ヘッダブロックの最大文字数 */
  SYSTEM_HEADER_MAX_LENGTH: 145,
  /** 即時アラートの概要・対応セクション最大文字数（Slack 上限3000文字対策） */
  SECTION_TEXT_MAX_LENGTH: 2500,
  /** システム通知本文の最大文字数 */
  SYSTEM_BODY_MAX_LENGTH: 2900,
  /** ダイジェスト各アイテムの概要最大文字数 */
  DIGEST_SUMMARY_MAX_LENGTH: 400,
  /** ダイジェスト各アイテムの推奨対応最大文字数 */
  DIGEST_ACTION_MAX_LENGTH: 250,
} as const;

/** 日時計算用の定数 */
export const DATE_CONSTANTS = {
  /** 日本標準時 (UTC+9) のオフセット（ミリ秒） */
  JST_OFFSET_MS: 9 * 60 * 60 * 1000,
  /** 1日あたりのミリ秒数 */
  MS_PER_DAY: 24 * 60 * 60 * 1000,
  /** Date#getUTCDay() における月曜日の値 */
  MONDAY_DAY_OF_WEEK: 1,
} as const;

/** XML / HTML 実体参照デコード用の名前付きエンティティ表 */
export const XML_NAMED_ENTITIES: Readonly<Record<string, string>> = {
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&apos;': "'",
  '&#39;': "'",
  '&nbsp;': ' ',
};
