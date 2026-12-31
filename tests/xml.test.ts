import { describe, expect, it } from 'vitest';
import { parseFeedXml } from '../src/utils/xml';

describe('parseFeedXml', () => {
  it('parses RSS 2.0 items with CDATA and HTML tags', () => {
    const rss = `<?xml version="1.0" encoding="UTF-8"?>
      <rss version="2.0">
        <channel>
          <item>
            <guid>inc-001</guid>
            <title><![CDATA[Azure App Service - Japan East]]></title>
            <link>https://azure.status.microsoft/inc-001</link>
            <description><![CDATA[<p>Investigating <b>500 errors</b> &amp; timeouts.</p>]]></description>
            <pubDate>Thu, 31 Dec 2026 05:00:00 GMT</pubDate>
          </item>
        </channel>
      </rss>`;

    const items = parseFeedXml(rss);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      id: 'inc-001',
      title: 'Azure App Service - Japan East',
      link: 'https://azure.status.microsoft/inc-001',
      description: 'Investigating 500 errors & timeouts.',
      publishedAt: 'Thu, 31 Dec 2026 05:00:00 GMT',
    });
  });

  it('parses JVN-style RSS 1.0 (RDF)', () => {
    const rdf = `<?xml version="1.0" encoding="UTF-8"?>
      <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dc="http://purl.org/dc/elements/1.1/">
        <item rdf:about="https://jvn.jp/vu/JVNVU999999/">
          <title>JVNVU#999999 PostgreSQL の脆弱性</title>
          <link>https://jvn.jp/vu/JVNVU999999/</link>
          <description>権限昇格の脆弱性が存在します。</description>
          <dc:date>2026-12-30T10:00:00+09:00</dc:date>
        </item>
      </rdf:RDF>`;

    const items = parseFeedXml(rdf);
    expect(items).toHaveLength(1);
    expect(items[0]?.title).toContain('PostgreSQL');
    expect(items[0]?.publishedAt).toBe('2026-12-30T10:00:00+09:00');
  });

  it('parses Atom feeds', () => {
    const atom = `<?xml version="1.0" encoding="UTF-8"?>
      <feed xmlns="http://www.w3.org/2005/Atom">
        <entry>
          <id>tag:example,2026:1</id>
          <title>Node.js Security Release</title>
          <link rel="alternate" href="https://nodejs.org/en/blog/vulnerability" />
          <summary>Critical fix for HTTP parser</summary>
          <updated>2026-12-31T00:00:00Z</updated>
        </entry>
      </feed>`;

    const items = parseFeedXml(atom);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      id: 'tag:example,2026:1',
      title: 'Node.js Security Release',
      link: 'https://nodejs.org/en/blog/vulnerability',
      description: 'Critical fix for HTTP parser',
      updatedAt: '2026-12-31T00:00:00Z',
    });
  });
});
