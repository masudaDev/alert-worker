import { AZURE_DEVOPS_TARGET_GEOGRAPHIES } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import type { Collector, CollectorContext, CollectorResult } from './types';

const AZURE_DEVOPS_STATUS_URL =
  'https://status.dev.azure.com/_apis/status/health?api-version=7.1-preview.1';

interface AzureDevOpsHealthResponse {
  status?: {
    health?: string;
    message?: string;
  };
  services?: Array<{
    id?: string;
    geographies?: Array<{
      id?: string;
      name?: string;
      health?: string;
    }>;
  }>;
}

export class AzureDevOpsCollector implements Collector {
  readonly source = 'AZURE_DEVOPS' as const;

  async collect(ctx: CollectorContext): Promise<CollectorResult> {
    const fetchFn = ctx.fetchFn ?? fetch;
    const res = await fetchFn(AZURE_DEVOPS_STATUS_URL, {
      headers: {
        Accept: 'application/json',
        'User-Agent': 'alert-worker/1.0',
      },
    });

    if (!res.ok) {
      throw new Error(`Azure DevOps Status API failed with HTTP ${res.status}`);
    }

    const data = (await res.json()) as AzureDevOpsHealthResponse;
    const overallHealth = (data.status?.health ?? 'healthy').toLowerCase();
    const overallMessage = data.status?.message ?? '';

    const affectedEntries: Array<{ service: string; geography: string; health: string }> = [];
    for (const svc of data.services ?? []) {
      const svcId = svc.id ?? 'Azure DevOps';
      for (const geo of svc.geographies ?? []) {
        const geoId = (geo.id ?? '').toUpperCase();
        const geoHealth = (geo.health ?? 'healthy').toLowerCase();
        if (geoHealth === 'healthy') continue;

        const isTargetGeo =
          AZURE_DEVOPS_TARGET_GEOGRAPHIES.includes(geoId) ||
          (geo.name ?? '').toLowerCase().includes('japan') ||
          (geo.name ?? '').toLowerCase().includes('asia');
        if (!isTargetGeo) continue;

        affectedEntries.push({
          service: svcId,
          geography: geo.name || geoId || 'Global',
          health: geoHealth,
        });
      }
    }

    const collected: RawCollectedItem[] = [];
    const hasGlobalIssue = overallHealth !== 'healthy' && affectedEntries.length > 0;
    const hasTargetedIssue = affectedEntries.length > 0;

    if (hasGlobalIssue || hasTargetedIssue) {
      const affectedServices = [...new Set(affectedEntries.map((e) => `Azure DevOps (${e.service})`))];
      const affectedGeos = [...new Set(affectedEntries.map((e) => e.geography))];
      const summaryLines = affectedEntries.map(
        (e) => `- Service: ${e.service}, Geography: ${e.geography}, Health: ${e.health}`,
      );

      // 同一障害の進行を追跡しやすいよう、対象サービス＋メッセージ先頭を安定キーにする
      const stableKey = `azdo-${affectedServices.sort().join('_').toLowerCase().replace(/[^a-z0-9_-]/g, '')}`;

      collected.push({
        category: 'AZURE_OUTAGE',
        source: 'AZURE_DEVOPS',
        externalId: stableKey,
        title: `Azure DevOps Status: ${overallHealth.toUpperCase()} (${affectedGeos.join(', ')})`,
        url: 'https://status.dev.azure.com/',
        description: [
          `Overall Health: ${overallHealth}`,
          overallMessage ? `Status Message: ${overallMessage}` : '',
          'Affected Components:',
          ...summaryLines,
        ]
          .filter(Boolean)
          .join('\n'),
        updatedAt: new Date().toISOString(),
        matchedHints: ['Azure DevOps'],
        metadata: {
          overallHealth,
          overallMessage,
          affectedEntries,
        },
      });
    }

    await ctx.stateRepo.save(this.source);
    return { source: this.source, items: collected };
  }
}
