/**
 * JVN（Japan Vulnerability Notes）RSS 1.0 (RDF) フィードコレクター。
 *
 * 日本国内向けの脆弱性対策情報フィードを条件付き GET（ETag / Last-Modified）で取得し、
 * 監視対象技術スタックのキーワードに一致する項目を抽出する。
 */
import { APP_CONSTANTS, EXTERNAL_URLS } from '../config/constants';
import { matchTechKeywords } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { parseFeedXml } from '../utils/xml';
import type { Collector, CollectorContext, CollectorResult } from './types';

export class JvnCollector implements Collector {
  readonly source = 'JVN' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);

    const headers: Record<string, string> = {
      'User-Agent': APP_CONSTANTS.USER_AGENT,
      Accept: 'application/rss+xml, application/rdf+xml, application/xml, text/xml',
    };
    if (prevState?.etag) headers['If-None-Match'] = prevState.etag;
    if (prevState?.last_modified) headers['If-Modified-Since'] = prevState.last_modified;

    const res = await fetchFn(EXTERNAL_URLS.JVN_RDF_FEED, { headers });
    if (res.status === 304) {
      await ctx.stateRepo.save(this.source, prevState?.etag, prevState?.last_modified);
      return { source: this.source, items: [], skippedByNotModified: true };
    }
    if (!res.ok) {
      throw new Error(`JVN feed fetch failed with HTTP ${res.status}`);
    }

    const xml = await res.text();
    const feedItems = parseFeedXml(xml);
    const collected: RawCollectedItem[] = [];

    for (const item of feedItems) {
      const combined = `${item.title}\n${item.description}`;
      const matched = matchTechKeywords(combined);
      if (matched.length === 0) continue;

      // タイトルや URL に含まれる公式識別子（JVN# / JVNDB#）があれば優先して ID 化
      const jvnIdMatch = `${item.id} ${item.title} ${item.link}`.match(/JVN(?:DB)?#[A-Z0-9-]+/i);
      const externalId = jvnIdMatch?.[0] ?? item.id;

      collected.push({
        category: 'VULNERABILITY',
        source: 'JVN',
        externalId,
        title: item.title,
        url: item.link || EXTERNAL_URLS.JVN_RDF_FEED,
        description: item.description || item.title,
        publishedAt: item.publishedAt,
        updatedAt: item.updatedAt,
        matchedHints: matched,
      });
    }

    await ctx.stateRepo.save(
      this.source,
      res.headers.get('etag'),
      res.headers.get('last-modified'),
    );

    return { source: this.source, items: collected };
  }
}
