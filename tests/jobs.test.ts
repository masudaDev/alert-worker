import { describe, expect, it, vi } from 'vitest';
import { GeminiAnalyzer } from '../src/analyzer/gemini';
import { AzureDevOpsCollector } from '../src/collectors/azure-devops';
import { GhsaCollector } from '../src/collectors/ghsa';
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

describe('GhsaCollector', () => {
  it('calls API without Authorization header when GITHUB_TOKEN is missing or whitespace-only', async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockImplementation(async () => new Response(JSON.stringify([]), { status: 200 }));
    const stateRepo = {
      get: vi.fn().mockResolvedValue(null),
      save: vi.fn().mockResolvedValue(undefined),
    } as unknown as CollectorStateRepository;

    expect(GhsaCollector.hasToken({} as Env)).toBe(false);
    expect(GhsaCollector.hasToken({ GITHUB_TOKEN: '   ' } as Env)).toBe(false);
    expect(GhsaCollector.hasToken({ GITHUB_TOKEN: 'ghp_test123' } as Env)).toBe(true);

    const collector = new GhsaCollector();
    await collector.collect({ env: { GITHUB_TOKEN: '  ' } as Env, stateRepo, fetchFn: mockFetch });

    expect(mockFetch).toHaveBeenCalledTimes(2);
    const headers = mockFetch.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(headers.Authorization).toBeUndefined();
  });

  it('sends Bearer token, filters matching advisories, and caches per-ecosystem ETags', async () => {
    const stateRepo = {
      get: vi.fn().mockResolvedValue(null),
      save: vi.fn().mockResolvedValue(undefined),
    } as unknown as CollectorStateRepository;

    const mockFetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('ecosystem=maven')) {
        return new Response(
          JSON.stringify([
            {
              ghsa_id: 'GHSA-1111-2222-3333',
              cve_id: 'CVE-2026-5001',
              html_url: 'https://github.com/advisories/GHSA-1111-2222-3333',
              summary: 'Spring Boot vulnerability',
              description: 'Details for Spring Boot',
              severity: 'high',
              cvss: { score: 8.1 },
              published_at: '2026-12-31T00:00:00Z',
              updated_at: '2026-12-31T01:00:00Z',
              vulnerabilities: [
                {
                  package: { ecosystem: 'maven', name: 'org.springframework.boot:spring-boot' },
                  vulnerable_version_range: '< 3.4.2',
                  first_patched_version: '3.4.2',
                },
              ],
            },
          ]),
          { status: 200, headers: { etag: 'W/"etag-maven-1"' } },
        );
      }
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { etag: 'W/"etag-npm-1"' },
      });
    });

    const collector = new GhsaCollector();
    const res = await collector.collect({
      env: { GITHUB_TOKEN: '  ghp_secret_token  ' } as Env,
      stateRepo,
      fetchFn: mockFetch,
    });

    expect(res.items).toHaveLength(1);
    expect(res.items[0]?.externalId).toBe('CVE-2026-5001');
    expect(res.items[0]?.matchedHints).toEqual(['Spring Boot']);
    expect(res.skippedByNotModified).toBeUndefined();

    expect(mockFetch).toHaveBeenCalledTimes(2);
    const firstHeaders = mockFetch.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(firstHeaders.Authorization).toBe('Bearer ghp_secret_token');
    expect(firstHeaders['If-None-Match']).toBeUndefined();

    expect(stateRepo.save).toHaveBeenCalledWith(
      'GHSA',
      JSON.stringify({ maven: 'W/"etag-maven-1"', npm: 'W/"etag-npm-1"' }),
    );
  });

  it('sends per-ecosystem If-None-Match and skips parsing on 304 Not Modified', async () => {
    const cachedEtags = JSON.stringify({ maven: 'W/"etag-maven-1"', npm: 'W/"etag-npm-1"' });
    const stateRepo = {
      get: vi.fn().mockResolvedValue({
        source: 'GHSA',
        etag: cachedEtags,
        last_modified: null,
        last_fetched_at: '2027-01-01 00:00:00',
      }),
      save: vi.fn().mockResolvedValue(undefined),
    } as unknown as CollectorStateRepository;

    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(null, { status: 304 }));

    const collector = new GhsaCollector();
    const res = await collector.collect({
      env: { GITHUB_TOKEN: 'ghp_secret_token' } as Env,
      stateRepo,
      fetchFn: mockFetch,
    });

    expect(res.items).toEqual([]);
    expect(res.skippedByNotModified).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(2);

    const mavenHeaders = mockFetch.mock.calls[0]?.[1]?.headers as Record<string, string>;
    const npmHeaders = mockFetch.mock.calls[1]?.[1]?.headers as Record<string, string>;
    expect(mavenHeaders['If-None-Match']).toBe('W/"etag-maven-1"');
    expect(npmHeaders['If-None-Match']).toBe('W/"etag-npm-1"');
    expect(stateRepo.save).toHaveBeenCalledWith('GHSA', cachedEtags);
  });

  it('formats clear diagnostics on HTTP 401 and HTTP 403 rate limit (with and without token)', async () => {
    const stateRepo = {
      get: vi.fn().mockResolvedValue(null),
      save: vi.fn().mockResolvedValue(undefined),
    } as unknown as CollectorStateRepository;

    const collector = new GhsaCollector();

    const mock401 = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 }),
    );
    await expect(
      collector.collect({
        env: { GITHUB_TOKEN: 'ghp_bad' } as Env,
        stateRepo,
        fetchFn: mock401,
      }),
    ).rejects.toThrow('GITHUB_TOKEN が無効または期限切れです');

    // 2027-01-01T12:30:00Z = 2027-01-01 21:30 JST (epoch 1798806600)
    const mock403Auth = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ message: 'API rate limit exceeded' }), {
        status: 403,
        headers: {
          'x-ratelimit-remaining': '0',
          'x-ratelimit-reset': '1798806600',
        },
      }),
    );
    await expect(
      collector.collect({
        env: { GITHUB_TOKEN: 'ghp_limited' } as Env,
        stateRepo,
        fetchFn: mock403Auth,
      }),
    ).rejects.toThrow('rate limit exceeded (HTTP 403 / リセット予定: 2027-01-01 21:30 JST)');

    const mock403Unauth = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ message: 'API rate limit exceeded for 104.23.248.113' }), {
        status: 403,
        headers: {
          'x-ratelimit-remaining': '0',
          'x-ratelimit-reset': '1798806600',
        },
      }),
    );
    await expect(
      collector.collect({
        env: {} as Env,
        stateRepo,
        fetchFn: mock403Unauth,
      }),
    ).rejects.toThrow('GITHUB_TOKEN 未設定のため共有 IP の未認証レート制限に抵触した可能性があります');
  });
});
