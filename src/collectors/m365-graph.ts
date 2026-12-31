import { matchAzureServices, matchM365Services } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import type { Collector, CollectorContext, CollectorResult } from './types';

interface TokenResponse {
  access_token?: string;
  error?: string;
  error_description?: string;
}

interface GraphServiceIssue {
  id: string;
  title?: string;
  service?: string;
  status?: string;
  classification?: string;
  impactDescription?: string;
  feature?: string;
  featureGroup?: string;
  isResolved?: boolean;
  startDateTime?: string;
  lastModifiedDateTime?: string;
  endDateTime?: string | null;
}

interface GraphIssuesResponse {
  value?: GraphServiceIssue[];
}

/**
 * オプション高精度コレクター: Microsoft Graph Service Health API
 * M365_TENANT_ID / M365_CLIENT_ID / M365_CLIENT_SECRET が設定されている場合のみ有効化される
 */
export class M365GraphCollector implements Collector {
  readonly source = 'M365_GRAPH' as const;

  static isConfigured(env: CollectorContext['env']): boolean {
    return Boolean(env.M365_TENANT_ID && env.M365_CLIENT_ID && env.M365_CLIENT_SECRET);
  }

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    if (!M365GraphCollector.isConfigured(ctx.env)) {
      return { source: this.source, items: [] };
    }

    const fetchFn = ctx.fetchFn ?? fetch;
    const token = await this.fetchAccessToken(ctx.env, fetchFn);

    const url =
      'https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/issues?$orderby=lastModifiedDateTime%20desc&$top=30';
    const res = await fetchFn(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
      },
    });

    if (!res.ok) {
      const text = await res.text();
      throw new Error(`M365 Graph API failed (${res.status}): ${text.slice(0, 200)}`);
    }

    const data = (await res.json()) as GraphIssuesResponse;
    const collected: RawCollectedItem[] = [];

    for (const issue of data.value ?? []) {
      const combined = [
        issue.service ?? '',
        issue.title ?? '',
        issue.feature ?? '',
        issue.featureGroup ?? '',
        issue.impactDescription ?? '',
      ].join('\n');

      const matchedM365 = matchM365Services(combined);
      const matchedEntra = matchAzureServices(combined).filter((s) => s === 'Microsoft Entra ID');
      if (matchedM365.length === 0 && matchedEntra.length === 0) continue;

      const isEntraOnly = matchedM365.length === 0 && matchedEntra.length > 0;

      collected.push({
        category: isEntraOnly ? 'AZURE_OUTAGE' : 'M365_OUTAGE',
        source: 'M365_GRAPH',
        externalId: issue.id,
        title: `[${issue.service ?? 'M365'}] ${issue.title ?? issue.id}`,
        url: 'https://admin.microsoft.com/#/servicehealth',
        description: [
          `Service: ${issue.service ?? 'Unknown'}`,
          `Classification: ${issue.classification ?? 'Unknown'}`,
          `Status: ${issue.status ?? 'Unknown'} (isResolved: ${String(Boolean(issue.isResolved))})`,
          issue.feature ? `Feature: ${issue.feature}` : '',
          issue.impactDescription ? `Impact: ${issue.impactDescription}` : '',
        ]
          .filter(Boolean)
          .join('\n'),
        publishedAt: issue.startDateTime,
        updatedAt: issue.lastModifiedDateTime,
        matchedHints: [...matchedM365, ...matchedEntra],
        metadata: {
          service: issue.service,
          status: issue.status,
          classification: issue.classification,
          isResolved: Boolean(issue.isResolved),
          endDateTime: issue.endDateTime ?? null,
        },
      });
    }

    await ctx.stateRepo.save(this.source);
    return { source: this.source, items: collected };
  }

  private async fetchAccessToken(
    env: CollectorContext['env'],
    fetchFn: typeof fetch,
  ): Promise<string> {
    const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(
      env.M365_TENANT_ID!,
    )}/oauth2/v2.0/token`;

    const body = new URLSearchParams({
      client_id: env.M365_CLIENT_ID!,
      client_secret: env.M365_CLIENT_SECRET!,
      scope: 'https://graph.microsoft.com/.default',
      grant_type: 'client_credentials',
    });

    const res = await fetchFn(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    const data = (await res.json()) as TokenResponse;
    if (!res.ok || !data.access_token) {
      throw new Error(
        `Entra ID token fetch failed (${res.status}): ${data.error_description ?? data.error ?? 'unknown'}`,
      );
    }

    return data.access_token;
  }
}
