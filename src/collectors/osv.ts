/**
 * OSV.dev (Open Source Vulnerabilities) コレクター。
 *
 * `tech-stack.ts` に定義された Maven / npm パッケージを一括で `/v1/querybatch` に照会し、
 * 直近更新分のみ詳細エンドポイント `/v1/vulns/{id}` を取得することで、
 * Cloudflare Workers 無料枠のサブリクエスト数制限内に収めつつ最新脆弱性を収集する。
 */
import {
  APP_CONSTANTS,
  COLLECTOR_CONFIG,
  DATE_CONSTANTS,
  EXTERNAL_URLS,
} from '../config/constants';
import { TECH_STACK_PROFILE } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import type { Collector, CollectorContext, CollectorResult } from './types';

interface OsvQuery {
  package: {
    ecosystem: string;
    name: string;
  };
  version?: string;
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: Array<{
      id: string;
      modified: string;
    }>;
  }>;
}

interface OsvVulnDetail {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  published?: string;
  modified?: string;
  severity?: Array<{ type: string; score: string }>;
  references?: Array<{ type?: string; url?: string }>;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

/**
 * SemVer の厳密なバージョン文字列（例: "3.4.1"）かを判定する。
 * "3.4.x" のようなワイルドカード表記は OSV API の version パラメータに渡せないため除外する。
 */
function isExactVersion(version: string): boolean {
  return /^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(version.trim());
}

export class OsvCollector implements Collector {
  readonly source = 'OSV' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const queries: OsvQuery[] = [];
    const queryStackNames: string[] = [];

    // 各監視技術スタックから OSV バッチクエリを組み立てる
    for (const stack of TECH_STACK_PROFILE) {
      if (!stack.osvPackages || stack.osvPackages.length === 0) continue;

      const exactVersions = (stack.versions ?? []).filter(isExactVersion);
      for (const pkg of stack.osvPackages) {
        if (exactVersions.length > 0) {
          for (const ver of exactVersions) {
            queries.push({ package: pkg, version: ver });
            queryStackNames.push(stack.name);
          }
        } else {
          // 厳密バージョン未指定の場合はパッケージ単位で広めに照会し、後段の AI で絞り込む
          queries.push({ package: pkg });
          queryStackNames.push(stack.name);
        }
      }
    }

    if (queries.length === 0) {
      return { source: this.source, items: [] };
    }

    const batchRes = await fetchFn(EXTERNAL_URLS.OSV_QUERY_BATCH_API, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': APP_CONSTANTS.USER_AGENT,
      },
      body: JSON.stringify({ queries }),
    });

    if (!batchRes.ok) {
      const text = await batchRes.text();
      throw new Error(
        `OSV querybatch failed (${batchRes.status}): ${text.slice(0, COLLECTOR_CONFIG.ERROR_SNIPPET_MAX_LENGTH)}`,
      );
    }

    const batchData = (await batchRes.json()) as OsvBatchResponse;
    const cutoffMs = Date.now() - COLLECTOR_CONFIG.OSV_RECENT_WINDOW_DAYS * DATE_CONSTANTS.MS_PER_DAY;

    // 複数クエリで重複した OSV ID を統合しつつ、直近更新ウィンドウ内の候補だけを抽出
    const candidateMap = new Map<string, { id: string; modified: string; hints: Set<string> }>();
    (batchData.results ?? []).forEach((res, idx) => {
      const stackName = queryStackNames[idx] ?? 'Unknown';
      for (const vuln of res.vulns ?? []) {
        const modMs = Date.parse(vuln.modified);
        if (!Number.isNaN(modMs) && modMs < cutoffMs) continue;

        const existing = candidateMap.get(vuln.id);
        if (existing) {
          existing.hints.add(stackName);
        } else {
          candidateMap.set(vuln.id, {
            id: vuln.id,
            modified: vuln.modified,
            hints: new Set([stackName]),
          });
        }
      }
    });

    // 更新日時が新しい順に上位 N 件のみ詳細 API を取得（サブリクエスト上限対策）
    const sortedCandidates = [...candidateMap.values()]
      .sort((a, b) => b.modified.localeCompare(a.modified))
      .slice(0, COLLECTOR_CONFIG.OSV_MAX_DETAIL_FETCHES);

    const collected: RawCollectedItem[] = [];
    for (const cand of sortedCandidates) {
      const detailRes = await fetchFn(
        `${EXTERNAL_URLS.OSV_VULN_DETAIL_API_BASE}/${encodeURIComponent(cand.id)}`,
        { headers: { 'User-Agent': APP_CONSTANTS.USER_AGENT } },
      );
      if (!detailRes.ok) continue;

      const detail = (await detailRes.json()) as OsvVulnDetail;
      // GHSA と同一 CVE で名寄せできるよう CVE エイリアスを優先して externalId に採用
      const cveAlias = detail.aliases?.find((a) => a.startsWith('CVE-'));
      const externalId = cveAlias ?? detail.id;
      const advisoryUrl =
        detail.references?.find((r) => r.type === 'ADVISORY')?.url ??
        detail.references?.[0]?.url ??
        `${EXTERNAL_URLS.OSV_WEB_VULN_BASE}/${detail.id}`;

      const affectedSummary = (detail.affected ?? [])
        .map((a) => {
          const name = a.package?.name ?? 'unknown';
          const fixedVersions = (a.ranges ?? [])
            .flatMap((r) => r.events ?? [])
            .map((e) => e.fixed)
            .filter(Boolean);
          return `${name}${fixedVersions.length > 0 ? ` (修正版: ${fixedVersions.join(', ')})` : ''}`;
        })
        .slice(0, COLLECTOR_CONFIG.OSV_MAX_AFFECTED_SUMMARY);

      collected.push({
        category: 'VULNERABILITY',
        source: 'OSV',
        externalId,
        title: detail.summary || externalId,
        url: advisoryUrl,
        description: [
          detail.details ?? detail.summary ?? '',
          affectedSummary.length > 0 ? `\n影響パッケージ:\n- ${affectedSummary.join('\n- ')}` : '',
        ]
          .filter(Boolean)
          .join('\n'),
        publishedAt: detail.published,
        updatedAt: detail.modified,
        matchedHints: [...cand.hints],
        metadata: {
          osvId: detail.id,
          aliases: detail.aliases ?? [],
          severity: detail.severity ?? [],
          affectedSummary,
        },
      });
    }

    await ctx.stateRepo.save(this.source);
    return { source: this.source, items: collected };
  }
}
