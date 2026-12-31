/**
 * Google Gemini API (Structured Outputs) クライアント。
 *
 * 収集済みの脆弱性情報およびクラウド障害情報を JSON Schema 付きで分析させ、
 * 対象判定・重要度評価・日本語要約を型安全な構造化データとして取得する。
 */
import { EXTERNAL_URLS, GEMINI_CONFIG } from '../config/constants';
import type {
  CloudOutageAnalysisResult,
  RawCollectedItem,
  VulnerabilityAnalysisResult,
} from '../types';
import {
  buildCloudOutageSystemPrompt,
  buildCloudOutageUserPrompt,
  buildVulnerabilitySystemPrompt,
  buildVulnerabilityUserPrompt,
} from './prompts';

/** 脆弱性分析用の Gemini Structured Outputs スキーマ */
const VULNERABILITY_RESPONSE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    is_relevant: { type: 'BOOLEAN' },
    affected_stacks: { type: 'ARRAY', items: { type: 'STRING' } },
    version_impact: {
      type: 'STRING',
      enum: ['AFFECTED', 'POSSIBLY_AFFECTED', 'NOT_AFFECTED', 'UNKNOWN'],
    },
    severity: {
      type: 'STRING',
      enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'],
    },
    title_ja: { type: 'STRING' },
    summary_ja: { type: 'STRING' },
    recommended_action_ja: { type: 'STRING' },
    reason_ja: { type: 'STRING' },
  },
  required: [
    'is_relevant',
    'affected_stacks',
    'version_impact',
    'severity',
    'title_ja',
    'summary_ja',
    'recommended_action_ja',
    'reason_ja',
  ],
};

/** クラウド障害分析用の Gemini Structured Outputs スキーマ */
const CLOUD_OUTAGE_RESPONSE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    platform: { type: 'STRING', enum: ['AZURE', 'M365'] },
    is_relevant: { type: 'BOOLEAN' },
    affected_services: { type: 'ARRAY', items: { type: 'STRING' } },
    affected_regions: { type: 'ARRAY', items: { type: 'STRING' } },
    incident_status: {
      type: 'STRING',
      enum: ['INVESTIGATING', 'IDENTIFIED', 'MITIGATING', 'RESOLVED', 'UNKNOWN'],
    },
    severity: {
      type: 'STRING',
      enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
    },
    title_ja: { type: 'STRING' },
    summary_ja: { type: 'STRING' },
    impact_ja: { type: 'STRING' },
    reason_ja: { type: 'STRING' },
  },
  required: [
    'platform',
    'is_relevant',
    'affected_services',
    'affected_regions',
    'incident_status',
    'severity',
    'title_ja',
    'summary_ja',
    'impact_ja',
    'reason_ja',
  ],
};

interface GeminiApiResponse {
  candidates?: Array<{
    content?: {
      parts?: Array<{ text?: string }>;
    };
    finishReason?: string;
  }>;
  error?: {
    code?: number;
    message?: string;
    status?: string;
  };
}

/**
 * Gemini API を用いたアラート分析クラス
 */
export class GeminiAnalyzer {
  private readonly model: string;

  /**
   * @param apiKey Gemini API キー
   * @param model 使用するモデル ID（未指定時は `GEMINI_CONFIG.DEFAULT_MODEL`）
   * @param fetchFn テスト差し替え用の fetch 実装。
   *                Cloudflare Workers では `this.fetchFn(...)` 形式の直接呼び出しで
   *                `Illegal invocation` が起きるため、アロー関数でラップして保持する。
   */
  constructor(
    private readonly apiKey: string,
    model?: string,
    private readonly fetchFn: typeof fetch = (input, init) => fetch(input, init),
  ) {
    this.model = model && model.trim().length > 0 ? model.trim() : GEMINI_CONFIG.DEFAULT_MODEL;
  }

  /**
   * 脆弱性アイテムを分析し、利用技術・バージョンへの影響と重要度を評価する
   */
  async analyzeVulnerability(
    item: RawCollectedItem,
  ): Promise<{ result: VulnerabilityAnalysisResult; rawJson: string }> {
    return this.callStructuredOutput<VulnerabilityAnalysisResult>(
      buildVulnerabilitySystemPrompt(),
      buildVulnerabilityUserPrompt(item),
      VULNERABILITY_RESPONSE_SCHEMA,
    );
  }

  /**
   * Azure / Microsoft 365 の障害アイテムを分析し、対象サービス・リージョン影響とステータスを評価する
   */
  async analyzeCloudOutage(
    item: RawCollectedItem,
  ): Promise<{ result: CloudOutageAnalysisResult; rawJson: string }> {
    return this.callStructuredOutput<CloudOutageAnalysisResult>(
      buildCloudOutageSystemPrompt(),
      buildCloudOutageUserPrompt(item),
      CLOUD_OUTAGE_RESPONSE_SCHEMA,
    );
  }

  /**
   * Gemini generateContent API を JSON Schema 指定（Structured Outputs）で呼び出す共通メソッド
   */
  private async callStructuredOutput<T>(
    systemPrompt: string,
    userPrompt: string,
    responseSchema: Record<string, unknown>,
  ): Promise<{ result: T; rawJson: string }> {
    if (!this.apiKey) {
      throw new Error('GEMINI_API_KEY is not configured');
    }

    const endpoint = `${EXTERNAL_URLS.GEMINI_API_BASE}/${encodeURIComponent(
      this.model,
    )}:generateContent?key=${encodeURIComponent(this.apiKey)}`;

    const body = {
      systemInstruction: {
        parts: [{ text: systemPrompt }],
      },
      contents: [
        {
          role: 'user',
          parts: [{ text: userPrompt }],
        },
      ],
      generationConfig: {
        temperature: GEMINI_CONFIG.TEMPERATURE,
        responseMimeType: 'application/json',
        responseSchema,
      },
    };

    // Cloudflare Workers ランタイムの `Illegal invocation` 回避のためローカル変数へ取り出して呼ぶ
    const fetchFn = this.fetchFn;
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    const data = (await res.json()) as GeminiApiResponse;
    if (!res.ok) {
      const msg = data.error?.message ?? `HTTP ${res.status}`;
      throw new Error(`Gemini API error (${this.model}): ${msg}`);
    }

    const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
    if (!text) {
      const reason = data.candidates?.[0]?.finishReason ?? 'EMPTY_RESPONSE';
      throw new Error(`Gemini returned empty structured output (${reason})`);
    }

    try {
      const parsed = JSON.parse(text) as T;
      return { result: parsed, rawJson: text };
    } catch (err) {
      throw new Error(
        `Failed to parse Gemini JSON output: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}
