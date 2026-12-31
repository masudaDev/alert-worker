import { describe, expect, it } from 'vitest';
import { createNotifier } from '../src/notifiers';
import { ResendEmailNotifier } from '../src/notifiers/email';
import type { AlertNotification } from '../src/notifiers/notifier';
import { SlackWebhookNotifier } from '../src/notifiers/slack';
import type { Env } from '../src/types';

function makeAlert(overrides?: Partial<AlertNotification>): AlertNotification {
  return {
    category: 'VULNERABILITY',
    severity: 'HIGH',
    titleJa: 'Spring Security 認証バイパスの脆弱性',
    summaryJa: '特定リクエストで認証がバイパスされる可能性があります。',
    actionOrImpactJa: 'Spring Security 6.4.3 以降へアップグレードしてください。',
    affectedTargets: ['Spring Security'],
    versionImpact: 'AFFECTED',
    sourceName: 'GHSA',
    externalId: 'CVE-2026-0001',
    url: 'https://github.com/advisories/GHSA-xxxx',
    ...overrides,
  };
}

describe('Notifiers', () => {
  it('builds Slack immediate payload with green color when RESOLVED', () => {
    const slack = new SlackWebhookNotifier('https://hooks.slack.com/services/test');
    const payload = slack.buildImmediatePayload(
      makeAlert({
        category: 'M365_OUTAGE',
        severity: 'CRITICAL',
        incidentStatus: 'RESOLVED',
        affectedTargets: ['Microsoft Teams'],
      }),
    );

    expect(payload.attachments?.[0]?.color).toBe('#2ECC71');
    expect(payload.text).toContain('✅');
  });

  it('chunks large Slack digests to stay under Block Kit 50-block limit', () => {
    const slack = new SlackWebhookNotifier('https://hooks.slack.com/services/test');
    const items = Array.from({ length: 23 }, (_, i) =>
      makeAlert({ externalId: `CVE-2026-${i}`, severity: 'MEDIUM' }),
    );
    const payloads = slack.buildDigestPayloads({
      dateLabel: '2026-12-31',
      items,
      weeklyHeartbeatSummary: '正常稼働中',
    });

    expect(payloads).toHaveLength(3);
    for (const p of payloads) {
      expect((p.attachments?.[0]?.blocks.length ?? 0) <= 50).toBe(true);
    }
  });

  it('escapes HTML safely in Resend email templates', () => {
    const email = new ResendEmailNotifier({
      apiKey: 're_test',
      from: 'Alert <onboarding@resend.dev>',
      to: ['user@example.com'],
    });
    const built = email.buildImmediateEmail(
      makeAlert({ titleJa: '<script>alert(1)</script> 脆弱性' }),
    );

    expect(built.html).not.toContain('<script>');
    expect(built.html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('creates Slack, Email, Composite, and Noop notifiers via factory', () => {
    const baseEnv = {
      DB: {} as D1Database,
      GEMINI_API_KEY: 'key',
      ADMIN_API_TOKEN: 'token',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/test',
      RESEND_API_KEY: 're_test',
      EMAIL_FROM: 'onboarding@resend.dev',
      EMAIL_TO: 'me@example.com',
    } as Env;

    expect(createNotifier({ ...baseEnv, NOTIFY_CHANNELS: 'slack' }).name).toBe('slack');
    expect(createNotifier({ ...baseEnv, NOTIFY_CHANNELS: 'email' }).name).toBe('email');
    expect(createNotifier({ ...baseEnv, NOTIFY_CHANNELS: 'slack,email' }).name).toBe('slack+email');
    expect(createNotifier(baseEnv, { dryRun: true }).name).toBe('noop');
  });
});
