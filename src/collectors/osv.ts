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

/** 1回の実行で詳細取得する最大件数（Workers無料枠のサブリクエスト制限保護） */
const MAX_OSV_DETAIL_FETCHES = 8;
/** 直近30日以内に更新された脆弱性のみ詳細照会対象とする */
const RECENT_WINDOW_DAYS = 30;

function isExactVersion(version: string): boolean {
  return /^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(version.trim());
}

export class OsvCollector implements Collector {
  readonly source = 'OSV' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const queries: OsvQuery[] = [];
    const queryStackNames: string[] = [];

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
          queries.push({ package: pkg });
          queryStackNames.push(stack.name);
        }
      }
    }

    if (queries.length === 0) {
      return { source: this.source, items: [] };
    }

    const batchRes = await fetchFn('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'alert-worker/1.0' },
      body: JSON.stringify({ queries }),
    });

    if (!batchRes.ok) {
      const text = await batchRes.text();
      throw new Error(`OSV querybatch failed (${batchRes.status}): ${text.slice(0, 200)}`);
    }

    const batchData = (await batchRes.json()) as OsvBatchResponse;
    const cutoffMs = Date.now() - RECENT_WINDOW_DAYS * 24 * 60 * 60 * 1000;

    // 重複排除しつつ最近更新された順にソート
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

    const sortedCandidates = [...candidateMap.values()]
      .sort((a, b) => b.modified.localeCompare(a.modified))
      .slice(0, MAX_OSV_DETAIL_FETCHES);

    const collected: RawCollectedItem[] = [];
    for (const cand of sortedCandidates) {
      const detailRes = await fetchFn(
        `https://api.osv.dev/v1/vulns/${encodeURIComponent(cand.id)}`,
        { headers: { 'User-Agent': 'alert-worker/1.0' } },
      );
      if (!detailRes.ok) continue;

      const detail = (await detailRes.json()) as OsvVulnDetail;
      const cveAlias = detail.aliases?.find((a) => a.startsWith('CVE-'));
      const externalId = cveAlias ?? detail.id;
      const advisoryUrl =
        detail.references?.find((r) => r.type === 'ADVISORY')?.url ??
        detail.references?.[0]?.url ??
        `https://osv.dev/vulnerability/${detail.id}`;

      const affectedSummary = (detail.affected ?? [])
        .map((a) => {
          const name = a.package?.name ?? 'unknown';
          const fixedVersions = (a.ranges ?? [])
            .flatMap((r) => r.events ?? [])
            .map((e) => e.fixed)
            .filter(Boolean);
          return `${name}${fixedVersions.length > 0 ? ` (修正版: ${fixedVersions.join(', ')})` : ''}`;
        })
        .slice(0, 10);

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
