# alert-worker（自分特化型異常検知エージェント）

普段利用する技術スタック・バージョンおよびクラウドサービス（Microsoft Azure / Microsoft 365）に限定して、脆弱性情報とサービス障害を自動監視し、**Gemini API (`gemini-3.5-flash-lite` + Structured Outputs)** で対象判定・重要度評価・日本語要約を行ったうえで **Slack またはメール（Resend）** へ通知する Cloudflare Workers アプリケーションです。

---

## アーキテクチャ

![alert-worker アーキテクチャ図](docs/architecture.svg)

---

## 主な機能

- **脆弱性・緊急アップデート監視（3時間おき）**
  - 取得元: GitHub Advisory Database (GHSA) / OSV.dev Batch API / JVN RSS
  - 対象スタック: Java, Spring Boot, Spring Security, MyBatis, Node.js, TypeScript, React, Angular, PostgreSQL
  - バージョン絞り込み対応（`src/config/tech-stack.ts` の `versions` で管理）
  - 通知ポリシー: `CRITICAL` / `HIGH` は即時通知、`MEDIUM` / `LOW` は毎朝 09:00 JST に日次ダイジェスト通知
- **Azure & Microsoft 365 障害監視（10分おき）**
  - Azure 対象リージョン: `Japan East` / `Japan West` / `Global`
  - Azure 対象サービス: Web Apps, Functions, Logic Apps, Entra ID, Azure DevOps, Azure Database for PostgreSQL, Key Vault, Storage
  - Microsoft 365 (Office 365) 対象サービス: Outlook, Teams, Excel, SharePoint
    - デフォルトで認証不要のパブリックフィード（`status.cloud.microsoft`）を監視
    - Entra ID のアプリ登録（`ServiceHealth.Read.All`）ができる場合は Secrets を追加するだけで Microsoft Graph Service Health API が自動有効化
  - 障害発生・ステータス変化・復旧（`RESOLVED`）を即時通知
- **通知チャネル（環境変数 `NOTIFY_CHANNELS` で切替・併用可）**
  - Slack Incoming Webhook（Block Kit + 重要度別カラー）
  - メール（Resend API / レスポンシブ HTML メール）

---

## フォルダ構成

```text
alert-worker/
├── docs/
│   ├── architecture.svg        # システムアーキテクチャ図
│   └── specification.md        # 詳細仕様書
├── migrations/
│   └── 0001_init.sql           # Cloudflare D1 初期スキーマ定義
├── src/
│   ├── index.ts                # Workers エントリポイント（Cron / 管理用 HTTP API）
│   ├── types.ts                # 共通ドメイン型・Env・DB レコード型定義
│   ├── analyzer/               # Gemini API 分析モジュール
│   │   ├── gemini.ts           # Structured Outputs クライアント
│   │   └── prompts.ts          # 脆弱性・障害分析用プロンプト生成
│   ├── collectors/             # 外部ソース収集・1次フィルタ群
│   │   ├── types.ts            # コレクター共通インターフェース
│   │   ├── azure-status.ts     # Azure Status RSS 収集
│   │   ├── azure-devops.ts     # Azure DevOps Status API 収集
│   │   ├── m365-public.ts      # Microsoft 365 パブリックフィード収集
│   │   ├── m365-graph.ts       # Microsoft Graph Service Health API 収集（任意）
│   │   ├── ghsa.ts             # GitHub Advisory Database 収集
│   │   ├── osv.ts              # OSV.dev Batch API 収集
│   │   └── jvn.ts              # JVN RSS (RDF) 収集
│   ├── config/                 # 設定・定数管理
│   │   ├── constants.ts        # URL・Cron 式・制限値・通知表示などの定数一括管理
│   │   └── tech-stack.ts       # 監視対象技術・バージョン・クラウドサービス定義
│   ├── db/
│   │   └── repository.ts       # Cloudflare D1 リポジトリ（alerts / job_runs / collector_state）
│   ├── jobs/                   # 定期実行ジョブ
│   │   ├── cloud-outage.ts     # Azure / M365 障害監視ジョブ（10分おき）
│   │   ├── vulnerability.ts    # 脆弱性監視ジョブ（3時間おき）
│   │   └── daily-digest.ts     # 日次ダイジェスト & 月曜ハートビート（毎日 09:00 JST）
│   ├── notifiers/              # 通知チャネル実装
│   │   ├── index.ts            # 環境変数に応じた Notifier ファクトリ
│   │   ├── notifier.ts         # 共通インターフェース・Composite / Noop 実装
│   │   ├── email.ts            # Resend API HTML メール通知
│   │   └── slack.ts            # Slack Incoming Webhook (Block Kit) 通知
│   └── utils/                  # 共通ユーティリティ
│       ├── date.ts             # JST 日時フォーマット・曜日判定
│       ├── hash.ts             # SHA-256 ハッシュ計算（重複・変更検知用）
│       └── xml.ts              # RSS / RDF / Atom 軽量パーサ
├── tests/                      # Vitest ユニットテスト
│   ├── jobs.test.ts            # ジョブ実行・重複排除・復旧検知テスト
│   ├── notifiers.test.ts       # Slack / Email ペイロード・チャンク分割テスト
│   ├── routing.test.ts         # 管理用 API ルーティング・認証テスト
│   ├── tech-stack.test.ts      # 技術スタック・リージョン1次フィルタテスト
│   └── xml.test.ts             # XML / RSS パーステスト
├── .dev.vars.example           # ローカル開発用シークレット設定テンプレート
├── package.json                # 依存パッケージ・npm スクリプト定義
├── tsconfig.json               # TypeScript コンパイル設定
└── wrangler.toml               # Cloudflare Workers / D1 / Cron 設定
```

---

## セットアップ手順

### 1. 依存パッケージのインストール
```bash
npm install
```

### 2. 利用バージョンの設定（任意・後から変更可）
[`src/config/tech-stack.ts`](src/config/tech-stack.ts) の各技術の `versions` を実際の利用バージョンに合わせて編集します。  
`null` のままにしておくと、その技術については全バージョンを広めに監視します。

```ts
{
  name: 'Spring Boot',
  category: 'Backend',
  versions: ['3.3.x', '3.4.x'], // ← ここを書き換える
  ...
}
```

### 3. Cloudflare D1 データベースの作成 & マイグレーション
```bash
npx wrangler d1 create alert-worker-db
```
出力された `database_id` を [`wrangler.toml`](wrangler.toml) の `REPLACE_WITH_YOUR_D1_DATABASE_ID` に貼り付けます。

```bash
# ローカル D1 マイグレーション
npm run db:migrate:local

# 本番 D1 マイグレーション
npm run db:migrate:remote
```

### 4. 通知先と Secrets の設定
[`wrangler.toml`](wrangler.toml) の `NOTIFY_CHANNELS` を `"slack"`, `"email"`, `"slack,email"` のいずれかに設定します。

ローカル開発時は `.dev.vars.example` を `.dev.vars` にコピーして編集します。  
本番環境へは以下で Secrets を登録します：

```bash
npx wrangler secret put GEMINI_API_KEY
npx wrangler secret put ADMIN_API_TOKEN

# Slack を使う場合
npx wrangler secret put SLACK_WEBHOOK_URL

# メール (Resend) を使う場合
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put EMAIL_TO

# 推奨 (GHSA レート制限緩和 / Public read のみ・Cloudflare Workers 共有 IP の 403 回避)
npx wrangler secret put GITHUB_TOKEN

# 任意 (M365 Graph Service Health API を使う場合)
npx wrangler secret put M365_TENANT_ID
npx wrangler secret put M365_CLIENT_ID
npx wrangler secret put M365_CLIENT_SECRET
```

### 5. ローカル検証 & デプロイ
```bash
# 型チェック・ユニットテスト
npm run typecheck
npm test

# ローカル起動
npm run dev
```

起動後、手動トリガーで疎通確認できます（`dryRun=true` を付けると D1 更新・通知送信せずに動作確認できます）：
```bash
# ヘルスチェック
curl -H "Authorization: Bearer <ADMIN_API_TOKEN>" http://localhost:8787/health

# 通知テスト（Slack / メール疎通確認）
curl -X POST -H "Authorization: Bearer <ADMIN_API_TOKEN>" http://localhost:8787/trigger/test-notify

# 障害監視テスト（dryRun）
curl -X POST -H "Authorization: Bearer <ADMIN_API_TOKEN>" "http://localhost:8787/trigger/outage?dryRun=true"

# 脆弱性監視テスト（dryRun）
curl -X POST -H "Authorization: Bearer <ADMIN_API_TOKEN>" "http://localhost:8787/trigger/vulnerability?dryRun=true"
```

問題なければデプロイします：
```bash
npm run deploy
```
