import { describe, expect, it, vi } from 'vitest';
import { GeminiAnalyzer } from '../src/analyzer/gemini';
import { AzureDevOpsCollector } from '../src/collectors/azure-devops';
import type { CollectorStateRepository } from '../src/db/repository';
import type { Env, RawCollectedItem } from '../src/types';

describe('GeminiAnalyzer', () => {
  it('calls gemini-3.5-flash-lite with Structured Outputs schema and parses JSON', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      is_relevant: true,
                      affected_stacks: ['Spring Boot'],
                      version_impact: 'AFFECTED',
                      severity: 'HIGH',
                      title_ja: 'Spring Boot の重大な脆弱性',
                      summary_ja: 'リモート攻撃が可能な問題があります。',
                      recommended_action_ja: '3.4.2 へ更新してください。',
                      reason_ja: '監視対象に合致するため。',
                    }),
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const analyzer = new GeminiAnalyzer('test-key', 'gemini-3.5-flash-lite', mockFetch);
    const item: RawCollectedItem = {
      category: 'VULNERABILITY',
      source: 'GHSA',
      externalId: 'CVE-2026-1234',
      title: 'Spring Boot vulnerability',
      url: 'https://example.com',
      description: 'Details here',
      matchedHints: ['Spring Boot'],
    };

    const { result } = await analyzer.analyzeVulnerability(item);
    expect(result.is_relevant).toBe(true);
    expect(result.severity).toBe('HIGH');
    expect(result.version_impact).toBe('AFFECTED');

    const [url, init] = mockFetch.mock.calls[0]!;
    expect(String(url)).toContain('models/gemini-3.5-flash-lite:generateContent');
    const body = JSON.parse(String(init?.body));
    expect(body.generationConfig.responseMimeType).toBe('application/json');
    expect(body.generationConfig.responseSchema.required).toContain('version_impact');
  });
});

describe('AzureDevOpsCollector', () => {
  const dummyStateRepo = {
    get: vi.fn().mockResolvedValue(null),
    save: vi.fn().mockResolvedValue(undefined),
  } as unknown as CollectorStateRepository;

  const dummyEnv = {} as Env;

  it('detects degraded status in JP geography and ignores US-only issues', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          status: { health: 'degraded', message: 'Pipelines delays in Japan' },
          services: [
            {
              id: 'Pipelines',
              geographies: [
                { id: 'JP', name: 'Japan', health: 'degraded' },
                { id: 'US', name: 'United States', health: 'unhealthy' },
              ],
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const collector = new AzureDevOpsCollector();
    const result = await collector.collect({
      env: dummyEnv,
      stateRepo: dummyStateRepo,
      fetchFn: mockFetch,
    });

    expect(result.items).toHaveLength(1);
    expect(result.items[0]?.description).toContain('Japan');
    expect(result.items[0]?.description).not.toContain('United States');
  });

  it('returns empty array when JP and Global are healthy even if US is unhealthy', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          status: { health: 'degraded', message: 'US issue only' },
          services: [
            {
              id: 'Repos',
              geographies: [
                { id: 'JP', name: 'Japan', health: 'healthy' },
                { id: 'US', name: 'United States', health: 'unhealthy' },
              ],
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const collector = new AzureDevOpsCollector();
    const result = await collector.collect({
      env: dummyEnv,
      stateRepo: dummyStateRepo,
      fetchFn: mockFetch,
    });

    expect(result.items).toHaveLength(0);
  });
});
