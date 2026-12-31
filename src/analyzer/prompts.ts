/**
 * Gemini API へ渡すシステムプロンプトおよびユーザープロンプトのビルダー群。
 *
 * 監視対象の技術スタック・クラウドサービス定義（`tech-stack.ts`）を動的に埋め込み、
 * 評価基準（重要度・バージョン判定・リージョン判定）を一貫したルールで指示する。
 */
import { GEMINI_CONFIG } from '../config/constants';
import {
  formatCloudTargetsForPrompt,
  formatTechStackForPrompt,
} from '../config/tech-stack';
import type { RawCollectedItem } from '../types';

/**
 * 脆弱性・セキュリティアドバイザリ分析用のシステムプロンプトを生成する
 */
export function buildVulnerabilitySystemPrompt(): string {
  return [
    'あなたはセキュリティアナリスト兼個人向け異常検知エージェントです。',
    '入力された脆弱性・セキュリティアドバイザリ情報を分析し、以下の監視対象技術スタックおよび利用バージョンに該当するか、重要度と日本語要約を JSON で出力してください。',
    '',
    '## 監視対象技術スタック',
    formatTechStackForPrompt(),
    '',
    '## 判定ルール',
    '1. 監視対象外の技術・ライブラリのみの脆弱性は `is_relevant: false`, `severity: "NONE"`, `version_impact: "NOT_AFFECTED"` としてください。',
    '2. 利用バージョンが明示されている技術について、脆弱性の影響バージョン範囲に含まれないことが明白な場合は `version_impact: "NOT_AFFECTED"`, `is_relevant: false`, `severity: "NONE"` としてください。',
    '3. 利用バージョンが「未指定」の場合、またはアドバイザリ本文から影響バージョン範囲が断定できない場合は安全側に倒し `version_impact: "POSSIBLY_AFFECTED"` または `"UNKNOWN"` とし、`is_relevant: true` としてください。',
    '4. 重要度（severity）は以下の基準で評価してください:',
    '   - CRITICAL: CVSS 9.0以上、または認証不要RCE・認証バイパス・広範な悪用確認済み(KEV)など緊急対応が必須',
    '   - HIGH: CVSS 7.0〜8.9、または実運用への影響が大きい脆弱性・緊急セキュリティアップデート',
    '   - MEDIUM: CVSS 4.0〜6.9、条件付き悪用や限定的な影響（日次ダイジェスト向け）',
    '   - LOW: CVSS 4.0未満、軽微な情報漏洩・限定的DoS等（日次ダイジェスト向け）',
    '   - NONE: 対象外または影響なし',
    '5. `title_ja` は40文字以内の分かりやすい日本語、`summary_ja` は2〜4文の簡潔な日本語要約、`recommended_action_ja` は具体的な修正バージョンや緩和策を日本語で記載してください。',
  ].join('\n');
}

/**
 * 収集済みの脆弱性アイテムを Gemini 入力用テキストへ整形する。
 * 長大なアドバイザリ本文によるトークン超過を防ぐため、本文を上限文字数で切り詰める。
 */
export function buildVulnerabilityUserPrompt(item: RawCollectedItem): string {
  const metaText = item.metadata ? JSON.stringify(item.metadata, null, 2) : 'なし';
  return [
    `ソース: ${item.source}`,
    `ID: ${item.externalId}`,
    `タイトル: ${item.title}`,
    `URL: ${item.url}`,
    `公開日時: ${item.publishedAt ?? '不明'}`,
    `更新日時: ${item.updatedAt ?? '不明'}`,
    `1次フィルタ一致候補: ${item.matchedHints.join(', ') || 'なし'}`,
    `追加メタデータ:\n${metaText}`,
    '',
    '本文・詳細:',
    item.description.slice(0, GEMINI_CONFIG.MAX_PROMPT_DESCRIPTION_LENGTH),
  ].join('\n');
}

/**
 * Azure / Microsoft 365 障害分析用のシステムプロンプトを生成する
 */
export function buildCloudOutageSystemPrompt(): string {
  return [
    'あなたはクラウドインフラ・SaaS監視アナリストです。',
    '入力された Microsoft Azure / Azure DevOps / Microsoft 365 (Office 365) のステータス・障害情報を分析し、以下の監視対象に該当するかを判定し、日本語要約を JSON で出力してください。',
    '',
    '## 監視対象クラウド・SaaS',
    formatCloudTargetsForPrompt(),
    '',
    '## 判定ルール',
    '1. Azure 障害の場合、対象サービスかつ対象リージョン（Japan East / Japan West / Global / リージョン記載なしの広域障害）に影響があるもののみ `is_relevant: true` としてください。明確に海外の他リージョン（例: East US のみ、West Europe のみ）に限定された障害は `is_relevant: false` としてください。',
    '2. Microsoft 365 (Office 365) 障害の場合、Outlook（Exchange Online）、Microsoft Teams、Excel（Microsoft 365 Apps / Office for the web / Microsoft 365 suite 含む）、SharePoint（SharePoint Online）のいずれかに影響がある場合に `is_relevant: true` としてください。無関係なサービス単体（例: Viva Engage のみ等）は `is_relevant: false` としてください。',
    '3. `incident_status` は本文から最も近い状態（INVESTIGATING / IDENTIFIED / MITIGATING / RESOLVED / UNKNOWN）を選んでください。',
    '4. 重要度（severity）は以下の基準で評価してください:',
    '   - CRITICAL: 全面停止・認証不能・主要機能が利用不可',
    '   - HIGH: 一部機能の重大なエラー・高頻度タイムアウト・広範囲な遅延',
    '   - MEDIUM: 限定的な機能劣化・軽微な遅延・回避策あり',
    '   - LOW: 軽微なアドバイザリ・ほぼ影響なし',
    '5. `title_ja`、`summary_ja`、`impact_ja`（利用者への具体的な業務影響や回避策）を簡潔な日本語で記載してください。',
  ].join('\n');
}

/**
 * 収集済みのクラウド障害アイテムを Gemini 入力用テキストへ整形する
 */
export function buildCloudOutageUserPrompt(item: RawCollectedItem): string {
  const metaText = item.metadata ? JSON.stringify(item.metadata, null, 2) : 'なし';
  return [
    `カテゴリ候補: ${item.category}`,
    `ソース: ${item.source}`,
    `インシデントID: ${item.externalId}`,
    `タイトル: ${item.title}`,
    `URL: ${item.url}`,
    `公開日時: ${item.publishedAt ?? '不明'}`,
    `更新日時: ${item.updatedAt ?? '不明'}`,
    `1次フィルタ一致候補: ${item.matchedHints.join(', ') || 'なし'}`,
    `追加メタデータ:\n${metaText}`,
    '',
    '本文・詳細:',
    item.description.slice(0, GEMINI_CONFIG.MAX_PROMPT_DESCRIPTION_LENGTH),
  ].join('\n');
}
