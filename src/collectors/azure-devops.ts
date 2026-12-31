/**
 * Azure DevOps Status API コレクター。
 *
 * Azure DevOps のサービス別・Geography 別の稼働状況を取得し、
 * 対象地域（JP / GLOBAL / APAC / Japan / Asia）で healthy 以外の障害が発生している場合に抽出する。
 * 正常（healthy）へ戻った際の復旧検知は `cloud-outage.ts` ジョブ側で行う。
 */
import { APP_CONSTANTS, EXTERNAL_URLS } from '../config/constants';
import { AZURE_DEVOPS_TARGET_GEOGRAPHIES } from '../config/tech-stack';
import type { RawCollectedItem } from '../types';
import type { Collector, CollectorContext, CollectorResult } from './types';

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
    const res = await fetchFn(EXTERNAL_URLS.AZURE_DEVOPS_STATUS_API, {
      headers: {
        Accept: 'application/json',
        'User-Agent': APP_CONSTANTS.USER_AGENT,
      },
    });

    if (!res.ok) {
      throw new Error(`Azure DevOps Status API failed with HTTP ${res.status}`);
    }

    const data = (await res.json()) as AzureDevOpsHealthResponse;
    const overallHealth = (data.status?.health ?? 'healthy').toLowerCase();
    const overallMessage = data.status?.message ?? '';

    // 対象 Geography かつ healthy 以外のコンポーネントのみを抽出する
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

      // 同一障害のステータス変化・復旧を追跡できるよう、影響サービス集合から決定的な ID を生成する
      const stableKey = `azdo-${affectedServices.sort().join('_').toLowerCase().replace(/[^a-z0-9_-]/g, '')}`;

      collected.push({
        category: 'AZURE_OUTAGE',
        source: 'AZURE_DEVOPS',
        externalId: stableKey,
        title: `Azure DevOps Status: ${overallHealth.toUpperCase()} (${affectedGeos.join(', ')})`,
        url: EXTERNAL_URLS.AZURE_DEVOPS_STATUS_WEB,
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
