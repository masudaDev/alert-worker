import type { CollectorStateRepository } from '../db/repository';
import type { AlertSource, Env, RawCollectedItem } from '../types';

export interface CollectorContext {
  env: Env;
  stateRepo: CollectorStateRepository;
  fetchFn?: typeof fetch;
}

export interface CollectorResult {
  source: AlertSource;
  items: RawCollectedItem[];
  skippedByNotModified?: boolean;
}

export interface Collector {
  readonly source: AlertSource;
  collect(ctx: CollectorContext): Promise<CollectorResult>;
}
