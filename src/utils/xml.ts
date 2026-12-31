/**
 * RSS 2.0 / RSS 1.0 (RDF) / Atom フィード向けの軽量 XML パーサ。
 *
 * Cloudflare Workers 無料枠の CPU 時間・バンドルサイズ制約に配慮し、
 * 外部 XML パーサライブラリに依存せず正規表現ベースで必要最小限の要素を抽出する。
 */
import { XML_NAMED_ENTITIES } from '../config/constants';

/** パース後の共通フィードアイテム型 */
export interface FeedItem {
  id: string;
  title: string;
  link: string;
  description: string;
  publishedAt?: string;
  updatedAt?: string;
}

/**
 * CDATA セクションの展開および XML 名前付き・数値文字参照をデコードする
 */
export function decodeXmlEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(?:amp|lt|gt|quot|apos|#39|nbsp);/g, (m) => XML_NAMED_ENTITIES[m] ?? m)
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCodePoint(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)));
}

/**
 * HTML タグや script/style ブロックを除去し、連続空白を1つに正規化したプレーンテキストへ変換する
 */
export function stripHtmlTags(html: string): string {
  return decodeXmlEntities(html)
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * 候補タグ名の優先順で最初に一致した要素のテキスト内容を抽出する
 */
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

/**
 * Atom フィードの `<link href="..." />` または `<link>...</link>` からリンク URL を抽出する
 */
function extractAtomLink(block: string): string {
  const hrefMatch = block.match(/<link\b[^>]*\bhref=["']([^"']+)["'][^>]*\/?>/i);
  if (hrefMatch?.[1]) {
    return decodeXmlEntities(hrefMatch[1]).trim();
  }
  return extractTagContent(block, ['link']);
}

/**
 * RSS 2.0 / RSS 1.0 (RDF) / Atom の XML 文字列を共通の `FeedItem[]` へパースする。
 * まず `<item>` 形式（RSS/RDF）を探索し、0件であれば `<entry>` 形式（Atom）へフォールバックする。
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

    // RDF (JVN 等) では rdf:about 属性に一意 URL が入る場合があるためフォールバックに利用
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
