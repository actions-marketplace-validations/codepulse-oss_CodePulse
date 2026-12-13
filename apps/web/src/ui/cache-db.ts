import { openDB, type DBSchema, type IDBPDatabase } from 'idb';

interface CockpitCacheSchema extends DBSchema {
  kv: {
    key: string;
    value: {
      key: string;
      data: unknown;
      expiresAt: number | null;
      updatedAt: number;
    };
  };
}

const DB_NAME = 'codepulse-cockpit-cache';
const DB_VERSION = 1;
const memoryFallback = new Map<string, { data: unknown; expiresAt: number | null }>();
let dbPromise: Promise<IDBPDatabase<CockpitCacheSchema> | null> | null = null;

async function getCacheDb(): Promise<IDBPDatabase<CockpitCacheSchema> | null> {
  if (typeof indexedDB === 'undefined') return null;
  if (!dbPromise) {
    dbPromise = openDB<CockpitCacheSchema>(DB_NAME, DB_VERSION, {
      upgrade(db) {
        if (!db.objectStoreNames.contains('kv')) {
          db.createObjectStore('kv', { keyPath: 'key' });
        }
      }
    }).catch(() => null);
  }
  return dbPromise;
}

export async function cacheGet<T>(key: string): Promise<T | null> {
  const now = Date.now();
  try {
    const db = await getCacheDb();
    if (db) {
      const rec = await db.get('kv', key);
      if (rec) {
        if (rec.expiresAt !== null && rec.expiresAt <= now) {
          await db.delete('kv', key).catch(() => undefined);
          return null;
        }
        return rec.data as T;
      }
    }
  } catch {
    // Fall back to memory map
  }
  const mem = memoryFallback.get(key);
  if (!mem) return null;
  if (mem.expiresAt !== null && mem.expiresAt <= now) {
    memoryFallback.delete(key);
    return null;
  }
  return mem.data as T;
}

export async function cacheSet<T>(key: string, data: T, ttlMs = 30 * 60_000): Promise<void> {
  const expiresAt = ttlMs > 0 ? Date.now() + ttlMs : null;
  memoryFallback.set(key, { data, expiresAt });
  try {
    const db = await getCacheDb();
    if (db) {
      await db.put('kv', { key, data, expiresAt, updatedAt: Date.now() });
    }
  } catch {
    // Keep memory cache active
  }
}

export async function cacheDelete(key: string): Promise<void> {
  memoryFallback.delete(key);
  try {
    const db = await getCacheDb();
    if (db) {
      await db.delete('kv', key);
    }
  } catch {
    // ignore
  }
}
