# 詳細仕様書：自分特化型異常検知エージェント (`alert-worker`)

> 本ドキュメントは [README.md](../README.md) とあわせて管理するシステム詳細仕様書です。

## 1. 概要・目的
普段利用する技術スタックおよび利用バージョンに限定して、**CVE・重大な脆弱性・緊急アップデート**および **Microsoft Azure / Microsoft 365 (Office 365) の対象サービス障害**を自動収集するサーバーレス監視アプリケーション。  
収集した情報は **Gemini API (`gemini-3.5-flash-lite`)** により対象判定・バージョン影響評価・重要度分類・日本語要約を行い、重要度に応じて **Slack またはメール（併用可）へ即時通知・日次ダイジェスト通知**を行う。

## 2. 監視対象
- **Backend**: Java, Spring Boot, Spring Security, MyBatis, Node.js
- **Frontend**: TypeScript, React, Angular
- **Database**: PostgreSQL
- **Azure（対象リージョン: Japan East / Japan West / Global）**: Web Apps, Functions, Logic Apps, Entra ID, Azure DevOps, Azure Database for PostgreSQL, Key Vault, Storage
- **Microsoft 365 (Office 365)**: Outlook (Exchange Online), Teams, Excel (Microsoft 365 Apps / Web), SharePoint

利用バージョンは `src/config/tech-stack.ts` で一元管理し、`null` の項目は全バージョン対象としてフォールバックする。

## 3. スケジュール（Cloudflare Workers Cron Triggers）
- `*/10 * * * *`（10分おき）: Azure / Azure DevOps / Microsoft 365 障害監視（発生・ステータス変化・復旧を即時通知）
- `0 */3 * * *`（3時間おき）: 脆弱性監視（GHSA / OSV / JVN → `CRITICAL`/`HIGH` は即時通知、`MEDIUM`/`LOW` は D1 へ蓄積）
- `0 0 * * *`（毎日 09:00 JST）: 日次ダイジェスト送信 & 月曜稼働ハートビート

## 4. 通知先
環境変数 `NOTIFY_CHANNELS`（`"slack"`, `"email"`, `"slack,email"`）で切替・併用可能。
- Slack Incoming Webhook（Block Kit + 重要度色分け + 自動チャンク分割）
- メール（Resend API + レスポンシブ HTML メール）
