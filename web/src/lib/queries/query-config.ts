/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/query-config.ts
 */

export const QUERY_CONFIG = {
  STALE_TIME: {
    REALTIME: 5000,
    DETAIL: 30000,
    STATIC: 10 * 60 * 1000,
  },
  GC_TIME: {
    DEFAULT: 5 * 60 * 1000,
  },
  LIMIT: {
    DEFAULT: 50,
    DETAIL: 5000,
  },
} as const;
