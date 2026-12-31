/**
 * 日本標準時 (JST / UTC+9) での日時フォーマット・曜日判定ユーティリティ。
 *
 * Cloudflare Workers の実行環境は UTC 固定のため、
 * タイムゾーン依存の Intl を使わずオフセット加算＋UTC アクセサで決定的に計算する。
 */
import { DATE_CONSTANTS } from '../config/constants';

/**
 * 指定日時を JST の `YYYY-MM-DD` 形式へフォーマットする
 */
export function formatJstDate(date: Date = new Date()): string {
  const jst = new Date(date.getTime() + DATE_CONSTANTS.JST_OFFSET_MS);
  const y = jst.getUTCFullYear();
  const m = String(jst.getUTCMonth() + 1).padStart(2, '0');
  const d = String(jst.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

/**
 * 指定日時を JST の `YYYY-MM-DD HH:mm JST` 形式へフォーマットする
 */
export function formatJstDateTime(date: Date = new Date()): string {
  const jst = new Date(date.getTime() + DATE_CONSTANTS.JST_OFFSET_MS);
  const y = jst.getUTCFullYear();
  const m = String(jst.getUTCMonth() + 1).padStart(2, '0');
  const d = String(jst.getUTCDate()).padStart(2, '0');
  const hh = String(jst.getUTCHours()).padStart(2, '0');
  const mm = String(jst.getUTCMinutes()).padStart(2, '0');
  return `${y}-${m}-${d} ${hh}:${mm} JST`;
}

/**
 * 指定日時が JST 基準で月曜日かどうかを判定する（週次ハートビート送信判定用）
 */
export function isJstMonday(date: Date = new Date()): boolean {
  const jst = new Date(date.getTime() + DATE_CONSTANTS.JST_OFFSET_MS);
  return jst.getUTCDay() === DATE_CONSTANTS.MONDAY_DAY_OF_WEEK;
}
