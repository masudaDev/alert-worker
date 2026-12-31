import { matchTechKeywords } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { parseFeedXml } from '../utils/xml';
import type { Collector, CollectorContext, CollectorResult } from './types';

const JVN_RDF_URL = 'https://jvn.jp/rss/jvn.rdf';

export class JvnCollector implements Collector {
  readonly source = 'JVN' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);

    const headers: Record<string, string> = {
      'User-Agent': 'alert-worker/1.0',
      Accept: 'application/rss+xml, application/rdf+xml, application/xml, text/xml',
    };
    if (prevState?.etag) headers['If-None-Match'] = prevState.etag;
    if (prevState?.last_modified) headers['If-Modified-Since'] = prevState.last_modified;

    const res = await fetchFn(JVN_RDF_URL, { headers });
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

      const jvnIdMatch = `${item.id} ${item.title} ${item.link}`.match(/JVN(?:DB)?#[A-Z0-9-]+/i);
      const externalId = jvnIdMatch?.[0] ?? item.id;

      collected.push({
        category: 'VULNERABILITY',
        source: 'JVN',
        externalId,
        title: item.title,
        url: item.link || JVN_RDF_URL,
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
