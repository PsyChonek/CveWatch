import { sql } from 'drizzle-orm'
import { useDb, schema } from '../utils/db'
import { sourceStaleAfterMinutes } from '../utils/store'
import type { SourceName } from '../utils/store'

export default defineEventHandler(async () => {
  const db = useDb()
  const rows = await db.select().from(schema.sources)
  const [counts] = await db.select({
    total: sql<number>`count(*)::int`,
    last24h: sql<number>`count(*) filter (where ${schema.cves.ingestedAt} > now() - interval '24 hours')::int`,
    kev: sql<number>`count(*) filter (where ${schema.cves.kevAddedAt} is not null)::int`,
  }).from(schema.cves)
  const now = Date.now()
  const sources = (Object.keys(sourceStaleAfterMinutes) as SourceName[]).map((name) => {
    const row = rows.find(r => r.name === name)
    const last = row?.lastSuccessAt?.getTime() ?? null
    return {
      name,
      lastSuccessAt: row?.lastSuccessAt ?? null,
      lastRunAt: row?.lastRunAt ?? null,
      itemsLastRun: row?.itemsLastRun ?? 0,
      failing: Boolean(row?.lastErrorAt && (!row.lastSuccessAt || row.lastErrorAt > row.lastSuccessAt)),
      stale: last === null || now - last > sourceStaleAfterMinutes[name] * 60000,
      staleAfterMinutes: sourceStaleAfterMinutes[name],
    }
  })
  return { sources, counts }
})
