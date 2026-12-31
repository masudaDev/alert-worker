import { isAzureRegionRelevant, matchAzureServices } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { parseFeedXml } from '../utils/xml';
import type { Collector, CollectorContext, CollectorResult } from './types';

const AZURE_STATUS_RSS_URL = 'https://azurestatuscdn.azureedge.net/en-us/status/feed/';

export class AzureStatusCollector implements Collector {
  readonly source = 'AZURE_STATUS' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);

    const headers: Record<string, string> = {
      'User-Agent': 'alert-worker/1.0',
      Accept: 'application/rss+xml, application/xml, text/xml',
    };
    if (prevState?.etag) headers['If-None-Match'] = prevState.etag;
    if (prevState?.last_modified) headers['If-Modified-Since'] = prevState.last_modified;

    const res = await fetchFn(AZURE_STATUS_RSS_URL, { headers });
    if (res.status === 304) {
      await ctx.stateRepo.save(this.source, prevState?.etag, prevState?.last_modified);
      return { source: this.source, items: [], skippedByNotModified: true };
    }
    if (!res.ok) {
      throw new Error(`Azure Status RSS fetch failed with HTTP ${res.status}`);
    }

    const xml = await res.text();
    const feedItems = parseFeedXml(xml);
    const collected: RawCollectedItem[] = [];

    for (const item of feedItems) {
      const combined = `${item.title}\n${item.description}`;
      const matchedServices = matchAzureServices(combined);
      if (matchedServices.length === 0) continue;
      if (!isAzureRegionRelevant(combined)) continue;

      collected.push({
        category: 'AZURE_OUTAGE',
        source: 'AZURE_STATUS',
        externalId: item.id,
        title: item.title,
        url: item.link || 'https://azure.status.microsoft/en-us/status',
        description: item.description || item.title,
        publishedAt: item.publishedAt,
        updatedAt: item.updatedAt,
        matchedHints: matchedServices,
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
