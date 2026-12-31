const JST_OFFSET_MS = 9 * 60 * 60 * 1000;

export function formatJstDate(date: Date = new Date()): string {
  const jst = new Date(date.getTime() + JST_OFFSET_MS);
  const y = jst.getUTCFullYear();
  const m = String(jst.getUTCMonth() + 1).padStart(2, '0');
  const d = String(jst.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

export function formatJstDateTime(date: Date = new Date()): string {
  const jst = new Date(date.getTime() + JST_OFFSET_MS);
  const y = jst.getUTCFullYear();
  const m = String(jst.getUTCMonth() + 1).padStart(2, '0');
  const d = String(jst.getUTCDate()).padStart(2, '0');
  const hh = String(jst.getUTCHours()).padStart(2, '0');
  const mm = String(jst.getUTCMinutes()).padStart(2, '0');
  return `${y}-${m}-${d} ${hh}:${mm} JST`;
}

export function isJstMonday(date: Date = new Date()): boolean {
  const jst = new Date(date.getTime() + JST_OFFSET_MS);
  return jst.getUTCDay() === 1;
}
