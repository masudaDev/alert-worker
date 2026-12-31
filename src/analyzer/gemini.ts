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

const DEFAULT_GEMINI_MODEL = 'gemini-3.5-flash-lite';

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

export class GeminiAnalyzer {
  private readonly model: string;

  constructor(
    private readonly apiKey: string,
    model?: string,
    private readonly fetchFn: typeof fetch = (input, init) => fetch(input, init),
  ) {
    this.model = model && model.trim().length > 0 ? model.trim() : DEFAULT_GEMINI_MODEL;
  }

  async analyzeVulnerability(
    item: RawCollectedItem,
  ): Promise<{ result: VulnerabilityAnalysisResult; rawJson: string }> {
    return this.callStructuredOutput<VulnerabilityAnalysisResult>(
      buildVulnerabilitySystemPrompt(),
      buildVulnerabilityUserPrompt(item),
      VULNERABILITY_RESPONSE_SCHEMA,
    );
  }

  async analyzeCloudOutage(
    item: RawCollectedItem,
  ): Promise<{ result: CloudOutageAnalysisResult; rawJson: string }> {
    return this.callStructuredOutput<CloudOutageAnalysisResult>(
      buildCloudOutageSystemPrompt(),
      buildCloudOutageUserPrompt(item),
      CLOUD_OUTAGE_RESPONSE_SCHEMA,
    );
  }

  private async callStructuredOutput<T>(
    systemPrompt: string,
    userPrompt: string,
    responseSchema: Record<string, unknown>,
  ): Promise<{ result: T; rawJson: string }> {
    if (!this.apiKey) {
      throw new Error('GEMINI_API_KEY is not configured');
    }

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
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
        temperature: 0.1,
        responseMimeType: 'application/json',
        responseSchema,
      },
    };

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
