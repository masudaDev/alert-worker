/**
 * コンテンツ変更検知（重複排除）用のハッシュ計算ユーティリティ。
 */

/**
 * Web Crypto API を使って文字列の SHA-256 HEX ダイジェストを計算する。
 * D1 の `alerts.content_hash` と比較することで、内容に変化がないアイテムの再分析をスキップする。
 */
export async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
