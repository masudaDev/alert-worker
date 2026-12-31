export interface FeedItem {
  id: string;
  title: string;
  link: string;
  description: string;
  publishedAt?: string;
  updatedAt?: string;
}

const NAMED_ENTITIES: Record<string, string> = {
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&apos;': "'",
  '&#39;': "'",
  '&nbsp;': ' ',
};

export function decodeXmlEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(?:amp|lt|gt|quot|apos|#39|nbsp);/g, (m) => NAMED_ENTITIES[m] ?? m)
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCodePoint(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)));
}

export function stripHtmlTags(html: string): string {
  return decodeXmlEntities(html)
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractTagContent(block: string, tagNames: string[]): string {
  for (const tag of tagNames) {
    const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}>`, 'i');
    const match = block.match(regex);
    if (match?.[1]) {
      return decodeXmlEntities(match[1]).trim();
    }
  }
  return '';
}

function extractAtomLink(block: string): string {
  // <link rel="alternate" href="..." /> または <link href="..." />
  const hrefMatch = block.match(/<link\b[^>]*\bhref=["']([^"']+)["'][^>]*\/?>/i);
  if (hrefMatch?.[1]) {
    return decodeXmlEntities(hrefMatch[1]).trim();
  }
  return extractTagContent(block, ['link']);
}

/**
 * RSS 2.0 / RSS 1.0 (RDF) / Atom の軽量パーサ（Workers 無料枠の CPU 時間制限に配慮し正規表現ベースで最小限にパース）
 */
export function parseFeedXml(xml: string): FeedItem[] {
  const items: FeedItem[] = [];

  // RSS 2.0 / RSS 1.0 (RDF): <item ...>...</item>
  const itemMatches = xml.match(/<item\b[^>]*>[\s\S]*?<\/item>/gi) ?? [];
  for (const block of itemMatches) {
    const title = stripHtmlTags(extractTagContent(block, ['title']));
    const link = extractTagContent(block, ['link']);
    const guid = extractTagContent(block, ['guid', 'dc:identifier', 'sec:identifier']);
    const rawDesc = extractTagContent(block, ['description', 'content:encoded', 'summary']);
    const publishedAt = extractTagContent(block, ['pubDate', 'dc:date', 'published']);
    const updatedAt = extractTagContent(block, ['dc:modified', 'dcterms:modified', 'updated']);

    const rdfAboutMatch = block.match(/<item\b[^>]*\brdf:about=["']([^"']+)["']/i);
    const id = guid || link || rdfAboutMatch?.[1] || title;
    if (!title && !id) continue;

    items.push({
      id,
      title,
      link: link || rdfAboutMatch?.[1] || '',
      description: stripHtmlTags(rawDesc),
      publishedAt: publishedAt || undefined,
      updatedAt: updatedAt || undefined,
    });
  }

  if (items.length > 0) {
    return items;
  }

  // Atom: <entry ...>...</entry>
  const entryMatches = xml.match(/<entry\b[^>]*>[\s\S]*?<\/entry>/gi) ?? [];
  for (const block of entryMatches) {
    const title = stripHtmlTags(extractTagContent(block, ['title']));
    const link = extractAtomLink(block);
    const id = extractTagContent(block, ['id']) || link || title;
    const rawDesc = extractTagContent(block, ['content', 'summary']);
    const publishedAt = extractTagContent(block, ['published', 'created']);
    const updatedAt = extractTagContent(block, ['updated', 'modified']);

    if (!title && !id) continue;

    items.push({
      id,
      title,
      link,
      description: stripHtmlTags(rawDesc),
      publishedAt: publishedAt || undefined,
      updatedAt: updatedAt || undefined,
    });
  }

  return items;
}
