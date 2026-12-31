/**
 * GitHub Advisory Database (GHSA) コレクター。
 *
 * Maven / npm エコシステムのレビュー済みアドバイザリを最新更新順で取得し、
 * `tech-stack.ts` のパッケージプレフィックスに一致する脆弱性のみを抽出する。
 * `GITHUB_TOKEN` が設定されている場合は Bearer 認証を付与して API レート制限を緩和する。
 */
import { APP_CONSTANTS, COLLECTOR_CONFIG, EXTERNAL_URLS } from '../config/constants';
import { matchGhsaPackage } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import type { Collector, CollectorContext, CollectorResult } from './types';

interface GhsaAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  html_url: string;
  summary: string;
  description: string | null;
  severity: string | null;
  cvss?: {
    score?: number | null;
    vector_string?: string | null;
  };
  published_at: string;
  updated_at: string;
  vulnerabilities?: Array<{
    package?: {
      ecosystem?: string;
      name?: string;
    };
    vulnerable_version_range?: string | null;
    first_patched_version?: string | null;
  }>;
}

export class GhsaCollector implements Collector {
  readonly source = 'GHSA' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': APP_CONSTANTS.USER_AGENT,
      'X-GitHub-Api-Version': COLLECTOR_CONFIG.GHSA_API_VERSION,
    };
    if (ctx.env.GITHUB_TOKEN) {
      headers.Authorization = `Bearer ${ctx.env.GITHUB_TOKEN}`;
    }

    const collected: RawCollectedItem[] = [];
    // 複数エコシステム間で同一 CVE が重複ヒットするのを防ぐ
    const seenIds = new Set<string>();

    for (const ecosystem of COLLECTOR_CONFIG.GHSA_TARGET_ECOSYSTEMS) {
      const url = `${EXTERNAL_URLS.GHSA_ADVISORIES_API}?ecosystem=${ecosystem}&type=reviewed&per_page=${COLLECTOR_CONFIG.GHSA_PER_PAGE}&sort=updated&direction=desc`;
      const res = await fetchFn(url, { headers });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(
          `GHSA API (${ecosystem}) failed with HTTP ${res.status}: ${text.slice(0, COLLECTOR_CONFIG.ERROR_SNIPPET_MAX_LENGTH)}`,
        );
      }

      const advisories = (await res.json()) as GhsaAdvisory[];
      for (const adv of advisories) {
        const matchedStacks = new Set<string>();
        const affectedRanges: string[] = [];

        // アドバイザリ内の各影響パッケージが監視対象スタックに該当するか照合
        for (const v of adv.vulnerabilities ?? []) {
          const eco = v.package?.ecosystem ?? ecosystem;
          const pkgName = v.package?.name ?? '';
          if (!pkgName) continue;

          const hits = matchGhsaPackage(eco, pkgName);
          for (const h of hits) matchedStacks.add(h);

          if (hits.length > 0) {
            affectedRanges.push(
              `${pkgName} (範囲: ${v.vulnerable_version_range ?? '不明'}, 修正版: ${v.first_patched_version ?? '未定'})`,
            );
          }
        }

        if (matchedStacks.size === 0) continue;

        // OSV 等の他ソースと統合しやすいよう CVE ID を優先して externalId とする
        const externalId = adv.cve_id || adv.ghsa_id;
        if (seenIds.has(externalId)) continue;
        seenIds.add(externalId);

        collected.push({
          category: 'VULNERABILITY',
          source: 'GHSA',
          externalId,
          title: adv.summary || externalId,
          url: adv.html_url,
          description: [
            adv.description ?? adv.summary,
            affectedRanges.length > 0 ? `\n影響パッケージ:\n- ${affectedRanges.join('\n- ')}` : '',
          ]
            .filter(Boolean)
            .join('\n'),
          publishedAt: adv.published_at,
          updatedAt: adv.updated_at,
          matchedHints: [...matchedStacks],
          metadata: {
            ghsaId: adv.ghsa_id,
            cveId: adv.cve_id,
            ghsaSeverity: adv.severity,
            cvssScore: adv.cvss?.score ?? null,
            affectedRanges,
          },
        });
      }
    }

    await ctx.stateRepo.save(this.source);
    return { source: this.source, items: collected };
  }
}
