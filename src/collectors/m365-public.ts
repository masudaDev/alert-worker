/**
 * Microsoft 365 公式パブリックステータスフィードコレクター。
 *
 * Entra ID アプリ登録なしで利用できる公開フィード（`status.cloud.microsoft`）を
 * ETag / Last-Modified キャッシュ付きで監視し、大規模・広域障害を検知する。
 */
import { APP_CONSTANTS, EXTERNAL_URLS } from '../config/constants';
import { matchAzureServices, matchM365Services } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import { parseFeedXml } from '../utils/xml';
import type { Collector, CollectorContext, CollectorResult } from './types';

export class M365PublicCollector implements Collector {
  readonly source = 'M365_PUBLIC' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const prevState = await ctx.stateRepo.get(this.source);

    const headers: Record<string, string> = {
      'User-Agent': APP_CONSTANTS.USER_AGENT,
      Accept: 'application/rss+xml, application/xml, text/xml',
    };
    if (prevState?.etag) headers['If-None-Match'] = prevState.etag;
    if (prevState?.last_modified) headers['If-Modified-Since'] = prevState.last_modified;

    const res = await fetchFn(EXTERNAL_URLS.M365_PUBLIC_FEED, { headers });
    if (res.status === 304) {
      await ctx.stateRepo.save(this.source, prevState?.etag, prevState?.last_modified);
      return { source: this.source, items: [], skippedByNotModified: true };
    }
    if (!res.ok) {
      throw new Error(`M365 Public Status feed fetch failed with HTTP ${res.status}`);
    }

    const xml = await res.text();
    const feedItems = parseFeedXml(xml);
    const collected: RawCollectedItem[] = [];

    for (const item of feedItems) {
      const combined = `${item.title}\n${item.description}`;
      const matchedM365 = matchM365Services(combined);
      const matchedEntra = matchAzureServices(combined).filter((s) => s === 'Microsoft Entra ID');

      // 個別サービス名の記載がない M365 全般の広域障害も取りこぼさないよう AI 判定へ回す
      const isBroadM365 =
        matchedM365.length > 0 ||
        matchedEntra.length > 0 ||
        combined.toLowerCase().includes('microsoft 365') ||
        combined.toLowerCase().includes('office 365');

      if (!isBroadM365) continue;

      const isEntraOnly = matchedM365.length === 0 && matchedEntra.length > 0;
      collected.push({
        category: isEntraOnly ? 'AZURE_OUTAGE' : 'M365_OUTAGE',
        source: 'M365_PUBLIC',
        externalId: item.id,
        title: item.title,
        url: item.link || EXTERNAL_URLS.M365_PUBLIC_WEB,
        description: item.description || item.title,
        publishedAt: item.publishedAt,
        updatedAt: item.updatedAt,
        matchedHints: [...matchedM365, ...matchedEntra],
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
