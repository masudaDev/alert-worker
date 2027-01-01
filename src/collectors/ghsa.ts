/**
 * GitHub Advisory Database (GHSA) コレクター。
 *
 * Maven / npm エコシステムのレビュー済みアドバイザリを最新更新順で取得し、
 * `tech-stack.ts` のパッケージプレフィックスに一致する脆弱性のみを抽出する。
 * `GITHUB_TOKEN` が設定されている場合は Bearer 認証を付与して認証済みレート制限枠（5,000 req/時）を利用し、
 * エコシステム別の ETag (`If-None-Match`) による条件付き取得（304 Not Modified）にも対応する。
 */
import { APP_CONSTANTS, COLLECTOR_CONFIG, EXTERNAL_URLS } from '../config/constants';
import { matchGhsaPackage } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { formatJstDateTime } from '../utils/date';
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

/**
 * `collector_state.etag` に JSON 文字列で保存したエコシステム別 ETag マップを安全に復元する
 */
function parseEtagMap(raw: string | null | undefined): Record<string, string> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const result: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string' && v.length > 0) {
        result[k] = v;
      }
    }
    return result;
  } catch {
    return {};
  }
}

export class GhsaCollector implements Collector {
  readonly source = 'GHSA' as const;

  /**
   * GHSA REST API の認証用トークン (`GITHUB_TOKEN`) が設定されているか判定する
   */
  static hasToken(env: CollectorContext['env']): boolean {
    return Boolean(env.GITHUB_TOKEN?.trim());
  }

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const token = ctx.env.GITHUB_TOKEN?.trim() || undefined;
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);
    const prevEtags = parseEtagMap(prevState?.etag);
    const nextEtags: Record<string, string> = {};

    const baseHeaders: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': APP_CONSTANTS.USER_AGENT,
      'X-GitHub-Api-Version': COLLECTOR_CONFIG.GHSA_API_VERSION,
    };
    if (token) {
      baseHeaders.Authorization = `Bearer ${token}`;
    }

    const collected: RawCollectedItem[] = [];
    // 複数エコシステム間で同一 CVE が重複ヒットするのを防ぐ
    const seenIds = new Set<string>();
    let modifiedCount = 0;

    for (const ecosystem of COLLECTOR_CONFIG.GHSA_TARGET_ECOSYSTEMS) {
      const url = `${EXTERNAL_URLS.GHSA_ADVISORIES_API}?ecosystem=${ecosystem}&type=reviewed&per_page=${COLLECTOR_CONFIG.GHSA_PER_PAGE}&sort=updated&direction=desc`;
      const prevEtag = prevEtags[ecosystem];
      const headers: Record<string, string> = prevEtag
        ? { ...baseHeaders, 'If-None-Match': prevEtag }
        : baseHeaders;

      const res = await fetchFn(url, { headers });
      if (res.status === 304) {
        // 認証済みの 304 Not Modified は GitHub API のレート制限枠を消費しない
        if (prevEtag) {
          nextEtags[ecosystem] = prevEtag;
        }
        continue;
      }

      if (!res.ok) {
        const text = await res.text();
        if (res.status === 401) {
          throw new Error(
            `GHSA API (${ecosystem}) failed with HTTP 401: GITHUB_TOKEN が無効または期限切れです`,
          );
        }

        const remaining = res.headers.get('x-ratelimit-remaining');
        const resetHeader = res.headers.get('x-ratelimit-reset');
        const retryAfter = res.headers.get('retry-after');
        const isRateLimited =
          (res.status === 403 || res.status === 429) &&
          (remaining === '0' || retryAfter !== null || /rate limit/i.test(text));
        if (isRateLimited) {
          const resetSec = resetHeader ? Number.parseInt(resetHeader, 10) : Number.NaN;
          const resetInfo = Number.isFinite(resetSec)
            ? ` / リセット予定: ${formatJstDateTime(new Date(resetSec * 1000))}`
            : retryAfter
              ? ` / Retry-After: ${retryAfter}s`
              : '';
          const authHint = token
            ? ''
            : '（GITHUB_TOKEN 未設定のため共有 IP の未認証レート制限に抵触した可能性があります）';
          throw new Error(
            `GHSA API (${ecosystem}) rate limit exceeded (HTTP ${res.status}${resetInfo})${authHint}`,
          );
        }

        throw new Error(
          `GHSA API (${ecosystem}) failed with HTTP ${res.status}: ${text.slice(0, COLLECTOR_CONFIG.ERROR_SNIPPET_MAX_LENGTH)}`,
        );
      }

      modifiedCount++;
      const newEtag = res.headers.get('etag');
      if (newEtag) {
        nextEtags[ecosystem] = newEtag;
      } else if (prevEtag) {
        nextEtags[ecosystem] = prevEtag;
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

    const serializedEtags = Object.keys(nextEtags).length > 0 ? JSON.stringify(nextEtags) : null;
    await ctx.stateRepo.save(this.source, serializedEtags);

    return {
      source: this.source,
      items: collected,
      ...(modifiedCount === 0 ? { skippedByNotModified: true } : {}),
    };
  }
}
