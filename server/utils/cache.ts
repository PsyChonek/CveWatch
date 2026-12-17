// Options for the response caches on the public read endpoints. The cache store is a
// bounded LRU (nitro.storage.cache in nuxt.config.ts), so per-query keys are safe.
// swr is off: an entry past maxAge is rebuilt before answering, so a page nobody
// opened for a day never serves day-old data first. Concurrent misses on one key
// still share a single query. Browsers get max-age, and ETag answers repeats with 304.
export function publicCache(name: string, maxAge: number) {
  return { name, maxAge, swr: false }
}

// Drops every cached response of the named handlers, for data that changes in one batch
// (a job run) and should show at once instead of after maxAge. Nitro keys handler
// entries as `nitro:handlers:<name>:<path>.<hash>.json` in the cache storage.
export async function clearPublicCache(names: string[]): Promise<number> {
  const storage = useStorage('cache')
  let removed = 0
  for (const name of names) {
    for (const key of await storage.getKeys(`nitro:handlers:${name}`)) {
      await storage.removeItem(key)
      removed++
    }
  }
  return removed
}
