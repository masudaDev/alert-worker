/**
 * Microsoft Azure Status 公式 RSS フィードコレクター。
 *
 * ETag / Last-Modified による条件付き GET（304 Not Modified）に対応し、
 * 1次フィルタで監視対象 Azure サービスかつ対象リージョン（Japan East / Japan West / Global 等）に
 * 該当する障害アイテムだけを抽出して後段の Gemini 分析へ渡す。
 */
import { APP_CONSTANTS, EXTERNAL_URLS } from '../config/constants';
import { isAzureRegionRelevant, matchAzureServices } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { parseFeedXml } from '../utils/xml';
import type { Collector, CollectorContext, CollectorResult } from './types';

export class AzureStatusCollector implements Collector {
  readonly source = 'AZURE_STATUS' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);

    // 前回取得時の ETag / Last-Modified を付与して不要な転送とパースを削減
    const headers: Record<string, string> = {
      'User-Agent': APP_CONSTANTS.USER_AGENT,
      Accept: 'application/rss+xml, application/xml, text/xml',
    };
    if (prevState?.etag) headers['If-None-Match'] = prevState.etag;
    if (prevState?.last_modified) headers['If-Modified-Since'] = prevState.last_modified;

    const res = await fetchFn(EXTERNAL_URLS.AZURE_STATUS_RSS_FEED, { headers });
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

      // 1次フィルタ: 対象サービス名 & 対象リージョンに一致しない障害は AI 分析前に除外
      const matchedServices = matchAzureServices(combined);
      if (matchedServices.length === 0) continue;
      if (!isAzureRegionRelevant(combined)) continue;

      collected.push({
        category: 'AZURE_OUTAGE',
        source: 'AZURE_STATUS',
        externalId: item.id,
        title: item.title,
        url: item.link || EXTERNAL_URLS.AZURE_STATUS_WEB,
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
