/**
 * 外部ソースから脆弱性・障害情報を収集するコレクターの共通インターフェース定義。
 */
import type { CollectorStateRepository } from '../db/repository';
import type { AlertSource, Env, RawCollectedItem } from '../types';

/** コレクター実行時に渡される依存コンテキスト */
export interface CollectorContext {
  env: Env;
  /** ETag / Last-Modified キャッシュの読み書きに使うリポジトリ */
  stateRepo: CollectorStateRepository;
  /** ユニットテスト時にモック注入するための fetch 関数（省略時はグローバル fetch） */
  fetchFn?: typeof fetch;
}

/** コレクターの収集結果 */
export interface CollectorResult {
  source: AlertSource;
  /** 1次フィルタを通過した収集アイテム一覧 */
  items: RawCollectedItem[];
  /** HTTP 304 Not Modified により取得をスキップした場合 true */
  skippedByNotModified?: boolean;
}

/** 各データソース（GHSA / OSV / JVN / Azure / M365 等）コレクターの共通契約 */
export interface Collector {
  readonly source: AlertSource;
  collect(ctx: CollectorContext): Promise<CollectorResult>;
}
