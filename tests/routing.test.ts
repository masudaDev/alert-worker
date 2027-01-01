import { describe, expect, it, vi } from 'vitest';
import type { GeminiAnalyzer } from '../src/analyzer/gemini';
import type { Collector } from '../src/collectors/types';
import worker from '../src/index';
import { runCloudOutageJob } from '../src/jobs/cloud-outage';
import { runVulnerabilityJob } from '../src/jobs/vulnerability';
import type {
  AlertRecord,
  CloudOutageAnalysisResult,
  Env,
  RawCollectedItem,
  VulnerabilityAnalysisResult,
} from '../src/types';

/**
 * テスト用の最小限インメモリ D1 モック
 */
function createMockD1() {
  const alerts = new Map<string, AlertRecord>();
  let nextAlertId = 1;
  let nextJobId = 1;

  const db = {
    prepare(sql: string) {
      let bindings: unknown[] = [];
      const stmt = {
        bind(...args: unknown[]) {
          bindings = args;
          return stmt;
        },
        async first<T>() {
          if (sql.includes('FROM alerts WHERE source = ? AND external_id = ?')) {
            const key = `${String(bindings[0])}:${String(bindings[1])}`;
            return (alerts.get(key) as unknown as T) ?? null;
          }
          if (sql.includes('FROM collector_state')) {
            return null;
          }
          return null;
        },
        async all<T>() {
          if (sql.includes("notification_status = 'SENT'") && sql.includes('FROM alerts')) {
            const source = String(bindings[0]);
            const results = [...alerts.values()].filter(
              (a) =>
                a.source === source &&
                a.notification_status === 'SENT' &&
                a.incident_status !== 'RESOLVED',
            );
            return { results: results as unknown as T[] };
          }
          if (sql.includes('FROM job_runs')) {
            return { results: [] as unknown as T[] };
          }
          return { results: [] as unknown as T[] };
        },
        async run() {
          if (sql.includes('INSERT INTO job_runs')) {
            return { meta: { last_row_id: nextJobId++ } };
          }
          if (sql.includes('INSERT INTO alerts')) {
            const source = String(bindings[1]);
            const externalId = String(bindings[2]);
            const key = `${source}:${externalId}`;
            const existing = alerts.get(key);
            alerts.set(key, {
              id: existing?.id ?? nextAlertId++,
              category: bindings[0] as AlertRecord['category'],
              source: source as AlertRecord['source'],
              external_id: externalId,
              content_hash: String(bindings[3]),
              raw_title: String(bindings[4]),
              raw_url: String(bindings[5]),
              published_at: (bindings[6] as string | null) ?? null,
              updated_at: (bindings[7] as string | null) ?? null,
              is_relevant: Number(bindings[8]),
              severity: bindings[9] as AlertRecord['severity'],
              version_impact: (bindings[10] as AlertRecord['version_impact']) ?? null,
              incident_status: (bindings[11] as AlertRecord['incident_status']) ?? null,
              affected_stacks: String(bindings[12]),
              affected_regions: String(bindings[13]),
              title_ja: (bindings[14] as string | null) ?? null,
              summary_ja: (bindings[15] as string | null) ?? null,
              action_or_impact_ja: (bindings[16] as string | null) ?? null,
              ai_reason_ja: (bindings[17] as string | null) ?? null,
              ai_raw_json: (bindings[18] as string | null) ?? null,
              notification_status: bindings[19] as AlertRecord['notification_status'],
              notified_at: (bindings[20] as string | null) ?? existing?.notified_at ?? null,
              created_at: existing?.created_at ?? new Date().toISOString(),
              last_checked_at: new Date().toISOString(),
            });
            return { meta: { last_row_id: nextAlertId } };
          }
          return { meta: { last_row_id: 0 } };
        },
      };
      return stmt;
    },
  };

  return { db: db as unknown as D1Database, alerts };
}

describe('Job notification routing', () => {
  it('routes CRITICAL vulnerability to immediate notify, MEDIUM to digest queue, and skips NOT_AFFECTED', async () => {
    const { db, alerts } = createMockD1();
    const webhookMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('ok', { status: 200 }));

    const env = {
      DB: db,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
    } as Env;

    const fakeCollector: Collector = {
      source: 'GHSA',
      async collect() {
        return {
          source: 'GHSA',
          items: [
            {
              category: 'VULNERABILITY',
              source: 'GHSA',
              externalId: 'CVE-2026-1001',
              title: 'Critical Spring Boot RCE',
              url: 'https://example.com/1',
              description: 'Critical bug',
              matchedHints: ['Spring Boot'],
            },
            {
              category: 'VULNERABILITY',
              source: 'GHSA',
              externalId: 'CVE-2026-1002',
              title: 'Medium React XSS',
              url: 'https://example.com/2',
              description: 'Medium bug',
              matchedHints: ['React'],
            },
            {
              category: 'VULNERABILITY',
              source: 'GHSA',
              externalId: 'CVE-2026-1003',
              title: 'Old Angular 12 bug',
              url: 'https://example.com/3',
              description: 'Not affecting Angular 19',
              matchedHints: ['Angular'],
            },
          ],
        };
      },
    };

    const responses: Record<string, VulnerabilityAnalysisResult> = {
      'CVE-2026-1001': {
        is_relevant: true,
        affected_stacks: ['Spring Boot'],
        version_impact: 'AFFECTED',
        severity: 'CRITICAL',
        title_ja: 'Spring Boot 緊急 RCE',
        summary_ja: '即座に対応が必要です。',
        recommended_action_ja: '最新版へ更新してください。',
        reason_ja: '利用バージョンに該当',
      },
      'CVE-2026-1002': {
        is_relevant: true,
        affected_stacks: ['React'],
        version_impact: 'POSSIBLY_AFFECTED',
        severity: 'MEDIUM',
        title_ja: 'React 中程度 XSS',
        summary_ja: '条件付きで XSS が発生します。',
        recommended_action_ja: '次回アップデートで対応。',
        reason_ja: '影響可能性あり',
      },
      'CVE-2026-1003': {
        is_relevant: false,
        affected_stacks: ['Angular'],
        version_impact: 'NOT_AFFECTED',
        severity: 'NONE',
        title_ja: 'Angular 旧版脆弱性',
        summary_ja: '影響なし。',
        recommended_action_ja: '対応不要。',
        reason_ja: 'バージョン対象外',
      },
    };

    const fakeAnalyzer = {
      async analyzeVulnerability(item: RawCollectedItem) {
        const result = responses[item.externalId]!;
        return { result, rawJson: JSON.stringify(result) };
      },
    } as unknown as GeminiAnalyzer;

    const summary = await runVulnerabilityJob(env, { dryRun: false }, {
      collectors: [fakeCollector],
      analyzer: fakeAnalyzer,
    });

    expect(summary.status).toBe('SUCCESS');
    expect(summary.analyzedCount).toBe(3);
    expect(summary.notifiedCount).toBe(1);
    expect(summary.queuedForDigestCount).toBe(1);

    expect(alerts.get('GHSA:CVE-2026-1001')?.notification_status).toBe('SENT');
    expect(alerts.get('GHSA:CVE-2026-1002')?.notification_status).toBe('PENDING_DIGEST');
    expect(alerts.get('GHSA:CVE-2026-1003')?.notification_status).toBe('SKIPPED');
    expect(webhookMock).toHaveBeenCalledTimes(1);

    webhookMock.mockRestore();
  });

  it('skips initially already-RESOLVED outages, notifies active outage, and notifies on transition to RESOLVED', async () => {
    const { db, alerts } = createMockD1();
    const webhookMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('ok', { status: 200 }));

    const env = {
      DB: db,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
    } as Env;

    let phase: 'first' | 'second' = 'first';

    const fakeCollector: Collector = {
      source: 'M365_PUBLIC',
      async collect() {
        if (phase === 'first') {
          return {
            source: 'M365_PUBLIC',
            items: [
              {
                category: 'M365_OUTAGE',
                source: 'M365_PUBLIC',
                externalId: 'MO-OLD-RESOLVED',
                title: 'Old Teams issue (Resolved)',
                url: 'https://status.cloud.microsoft/',
                description: 'Already resolved yesterday',
                matchedHints: ['Microsoft Teams'],
              },
              {
                category: 'M365_OUTAGE',
                source: 'M365_PUBLIC',
                externalId: 'MO-ACTIVE-1',
                title: 'Outlook & SharePoint outage',
                url: 'https://status.cloud.microsoft/',
                description: 'Investigating sign-in errors',
                matchedHints: ['Outlook', 'SharePoint'],
              },
            ],
          };
        }
        return {
          source: 'M365_PUBLIC',
          items: [
            {
              category: 'M365_OUTAGE',
              source: 'M365_PUBLIC',
              externalId: 'MO-ACTIVE-1',
              title: 'Outlook & SharePoint outage - Resolved',
              url: 'https://status.cloud.microsoft/',
              description: 'Service has been restored',
              matchedHints: ['Outlook', 'SharePoint'],
            },
          ],
        };
      },
    };

    const fakeAnalyzer = {
      async analyzeCloudOutage(item: RawCollectedItem) {
        const result: CloudOutageAnalysisResult =
          item.externalId === 'MO-OLD-RESOLVED'
            ? {
                platform: 'M365',
                is_relevant: true,
                affected_services: ['Microsoft Teams'],
                affected_regions: ['Global'],
                incident_status: 'RESOLVED',
                severity: 'HIGH',
                title_ja: 'Teams 過去障害',
                summary_ja: '復旧済みです。',
                impact_ja: 'なし',
                reason_ja: '対象サービス',
              }
            : {
                platform: 'M365',
                is_relevant: true,
                affected_services: ['Outlook', 'SharePoint'],
                affected_regions: ['Global'],
                incident_status: phase === 'first' ? 'INVESTIGATING' : 'RESOLVED',
                severity: 'CRITICAL',
                title_ja: 'Outlook / SharePoint 障害',
                summary_ja: phase === 'first' ? '調査中です。' : '復旧しました。',
                impact_ja: 'メール送受信・ファイル閲覧不可',
                reason_ja: '対象サービス',
              };
        return { result, rawJson: JSON.stringify(result) };
      },
    } as unknown as GeminiAnalyzer;

    const firstRes = await runCloudOutageJob(env, { dryRun: false }, {
      collectors: [fakeCollector],
      analyzer: fakeAnalyzer,
    });
    expect(firstRes.notifiedCount).toBe(1);
    expect(alerts.get('M365_PUBLIC:MO-OLD-RESOLVED')?.notification_status).toBe('SKIPPED');
    expect(alerts.get('M365_PUBLIC:MO-ACTIVE-1')?.incident_status).toBe('INVESTIGATING');

    // 2回目: RESOLVED に遷移 → 復旧通知が飛ぶ
    phase = 'second';
    const secondRes = await runCloudOutageJob(env, { dryRun: false }, {
      collectors: [fakeCollector],
      analyzer: fakeAnalyzer,
    });
    expect(secondRes.notifiedCount).toBe(1);
    expect(alerts.get('M365_PUBLIC:MO-ACTIVE-1')?.incident_status).toBe('RESOLVED');
    expect(webhookMock).toHaveBeenCalledTimes(2);

    webhookMock.mockRestore();
  });

  it('immediately sends a system error notice on PARTIAL_ERROR (e.g. Gemini API failure)', async () => {
    const { db } = createMockD1();
    const webhookMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('ok', { status: 200 }));

    const env = {
      DB: db,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
    } as Env;

    const fakeCollector: Collector = {
      source: 'GHSA',
      async collect() {
        return {
          source: 'GHSA',
          items: [
            {
              category: 'VULNERABILITY',
              source: 'GHSA',
              externalId: 'CVE-2026-9999',
              title: 'Sample vuln',
              url: 'https://example.com/9999',
              description: 'Details',
              matchedHints: ['React'],
            },
          ],
        };
      },
    };

    const failingAnalyzer = {
      async analyzeVulnerability() {
        throw new Error('Gemini quota exceeded');
      },
    } as unknown as GeminiAnalyzer;

    const summary = await runVulnerabilityJob(env, { dryRun: false }, {
      collectors: [fakeCollector],
      analyzer: failingAnalyzer,
    });

    expect(summary.status).toBe('PARTIAL_ERROR');
    expect(summary.errors).toHaveLength(1);
    expect(webhookMock).toHaveBeenCalledTimes(1);

    const payload = JSON.parse(String(webhookMock.mock.calls[0]?.[1]?.body));
    expect(payload.text).toContain('脆弱性監視ジョブでエラーが発生しました (PARTIAL_ERROR)');
    expect(JSON.stringify(payload)).toContain('Gemini quota exceeded');

    webhookMock.mockRestore();
  });

  it('immediately sends a system error notice on FAILED cloud outage job, and suppresses notice on dryRun', async () => {
    const { db } = createMockD1();
    const webhookMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('ok', { status: 200 }));

    const env = {
      DB: db,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
    } as Env;

    const failingCollector: Collector = {
      source: 'AZURE_STATUS',
      async collect() {
        throw new Error('Azure feed HTTP 503');
      },
    };

    // dryRun=true の場合はエラー通知を送信しない
    const dryRes = await runCloudOutageJob(env, { dryRun: true }, {
      collectors: [failingCollector],
    });
    expect(dryRes.status).toBe('FAILED');
    expect(webhookMock).toHaveBeenCalledTimes(0);

    // 本番実行時は 1 回目の失敗でも即座にエラー通知を送信する
    const prodRes = await runCloudOutageJob(env, { dryRun: false }, {
      collectors: [failingCollector],
    });
    expect(prodRes.status).toBe('FAILED');
    expect(webhookMock).toHaveBeenCalledTimes(1);

    const payload = JSON.parse(String(webhookMock.mock.calls[0]?.[1]?.body));
    expect(payload.text).toContain('クラウド障害監視ジョブ (Azure/M365)でエラーが発生しました (FAILED)');
    expect(JSON.stringify(payload)).toContain('Azure feed HTTP 503');

    webhookMock.mockRestore();
  });

  it('sends a single crash notice when scheduled() fails with an unexpected D1 error', async () => {
    const brokenDb = {
      prepare() {
        throw new Error('D1 connection lost');
      },
    } as unknown as D1Database;

    const webhookMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('ok', { status: 200 }));
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const env = {
      DB: brokenDb,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
    } as Env;

    let scheduledPromise: Promise<unknown> | undefined;
    await worker.scheduled(
      { cron: '0 0 * * *' } as ScheduledController,
      env,
      {
        waitUntil(p: Promise<unknown>) {
          scheduledPromise = p;
        },
      } as unknown as ExecutionContext,
    );
    await scheduledPromise;

    expect(webhookMock).toHaveBeenCalledTimes(1);
    const payload = JSON.parse(String(webhookMock.mock.calls[0]?.[1]?.body));
    expect(payload.text).toContain('想定外エラーで停止しました');
    expect(JSON.stringify(payload)).toContain('D1 connection lost');

    consoleErrorSpy.mockRestore();
    webhookMock.mockRestore();
  });

  it('reports ghsaTokenConfigured status accurately on /health', async () => {
    const { db } = createMockD1();
    const baseEnv = {
      DB: db,
      NOTIFY_CHANNELS: 'slack',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'admin-secret',
    } as Env;

    const healthWithoutToken = await worker.fetch(
      new Request('https://example.com/health', {
        headers: { Authorization: 'Bearer admin-secret' },
      }),
      baseEnv,
      {} as ExecutionContext,
    );
    const bodyWithoutToken = (await healthWithoutToken.json()) as {
      ghsaTokenConfigured: boolean;
    };
    expect(bodyWithoutToken.ghsaTokenConfigured).toBe(false);

    const healthWithToken = await worker.fetch(
      new Request('https://example.com/health', {
        headers: { Authorization: 'Bearer admin-secret' },
      }),
      { ...baseEnv, GITHUB_TOKEN: 'ghp_configured' },
      {} as ExecutionContext,
    );
    const bodyWithToken = (await healthWithToken.json()) as { ghsaTokenConfigured: boolean };
    expect(bodyWithToken.ghsaTokenConfigured).toBe(true);
  });
});
