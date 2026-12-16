import { gte, sql } from 'drizzle-orm'
import { fillHours } from '../../../shared/stats'
import { publicCache } from '../../utils/cache'
import { useDb, schema } from '../../utils/db'
import { sourceStaleAfterMinutes } from '../../utils/store'
import type { SourceName } from '../../utils/store'

const historyHours = 24

// Source health for the status page, which polls it every minute, and the home page.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const now = new Date()
  const since = new Date(Math.floor(now.getTime() / 3600000) * 3600000 - (historyHours - 1) * 3600000)

  const hour = sql<string>`to_char(date_trunc('hour', ${schema.sourceRuns.startedAt} at time zone 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"')`
  const [rows, [counts], runRows] = await Promise.all([
    db.select().from(schema.sources),
    db.select({
      total: sql<number>`count(*)::int`,
      last24h: sql<number>`count(*) filter (where ${schema.cves.ingestedAt} > now() - interval '24 hours')::int`,
      kev: sql<number>`count(*) filter (where ${schema.cves.kevAddedAt} is not null)::int`,
      published30: sql<number>`count(*) filter (where ${schema.cves.state} = 'PUBLISHED' and ${schema.cves.publishedAt} >= now() - interval '30 days')::int`,
    }).from(schema.cves),
    db.select({
      source: schema.sourceRuns.source,
      hour,
      runs: sql<number>`count(*)::int`,
      ok: sql<number>`count(*) filter (where ${schema.sourceRuns.ok})::int`,
      items: sql<number>`coalesce(sum(${schema.sourceRuns.items}), 0)::int`,
      totalMs: sql<number>`coalesce(sum(${schema.sourceRuns.durationMs}), 0)::bigint`,
    }).from(schema.sourceRuns)
      .where(gte(schema.sourceRuns.startedAt, since))
      .groupBy(schema.sourceRuns.source, hour),
  ])

  const nowMs = now.getTime()
  const sources = (Object.keys(sourceStaleAfterMinutes) as SourceName[]).map((name) => {
    const row = rows.find(r => r.name === name)
    const last = row?.lastSuccessAt?.getTime() ?? null
    const mine = runRows.filter(r => r.source === name)
    const runs = mine.reduce((s, r) => s + r.runs, 0)
    return {
      name,
      lastSuccessAt: row?.lastSuccessAt ?? null,
      lastRunAt: row?.lastRunAt ?? null,
      itemsLastRun: row?.itemsLastRun ?? 0,
      failing: Boolean(row?.lastErrorAt && (!row.lastSuccessAt || row.lastErrorAt > row.lastSuccessAt)),
      stale: last === null || nowMs - last > sourceStaleAfterMinutes[name] * 60000,
      staleAfterMinutes: sourceStaleAfterMinutes[name],
      // Last 24 hours of runs. Whether each run worked, never the error text.
      history: {
        hours: fillHours(mine, historyHours, now),
        runs,
        ok: mine.reduce((s, r) => s + r.ok, 0),
        items: mine.reduce((s, r) => s + r.items, 0),
        avgMs: runs ? Math.round(mine.reduce((s, r) => s + Number(r.totalMs), 0) / runs) : null,
      },
    }
  })
  return { sources, counts }
}, publicCache('status', 60))
