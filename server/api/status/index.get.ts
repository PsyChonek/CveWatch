import { and, gte, inArray, sql } from 'drizzle-orm'
import { fillRunBuckets, runBucketStarts } from '../../../shared/stats'
import type { RunUnit } from '../../../shared/stats'
import { publicCache } from '../../utils/cache'
import { useDb, schema } from '../../utils/db'
import { sourceStaleAfterMinutes } from '../../utils/store'
import type { SourceName } from '../../utils/store'

// Cell size of each source's run history, matching its schedule in nuxt.config.ts.
const historyUnit: Record<SourceName, RunUnit> = {
  cvelist: 'hour',
  kev: 'hour',
  ghsa: 'hour',
  releases: 'hour',
  epss: 'day',
  names: 'hour',
}

function runsPer(unit: RunUnit, now: Date) {
  const { sourceRuns } = schema
  const names = (Object.keys(historyUnit) as SourceName[]).filter(n => historyUnit[n] === unit)
  // The unit is one of two fixed words, inlined so GROUP BY sees the same expression.
  const start = sql<string>`to_char(date_trunc(${sql.raw(`'${unit}'`)}, ${sourceRuns.startedAt} at time zone 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"')`
  return useDb().select({
    source: sourceRuns.source,
    start,
    runs: sql<number>`count(*)::int`,
    ok: sql<number>`count(*) filter (where ${sourceRuns.ok})::int`,
    items: sql<number>`coalesce(sum(${sourceRuns.items}), 0)::int`,
    totalMs: sql<number>`coalesce(sum(${sourceRuns.durationMs}), 0)::bigint`,
  }).from(sourceRuns)
    .where(and(inArray(sourceRuns.source, names), gte(sourceRuns.startedAt, new Date(runBucketStarts(unit, now)[0]!))))
    .groupBy(sourceRuns.source, start)
}

// Source health for the status page, which polls it every minute, and the home page.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const now = new Date()

  const [rows, [counts], hourRows, dayRows] = await Promise.all([
    db.select().from(schema.sources),
    db.select({
      total: sql<number>`count(*)::int`,
      last24h: sql<number>`count(*) filter (where ${schema.cves.ingestedAt} > now() - interval '24 hours')::int`,
      kev: sql<number>`count(*) filter (where ${schema.cves.kevAddedAt} is not null)::int`,
      published30: sql<number>`count(*) filter (where ${schema.cves.state} = 'PUBLISHED' and ${schema.cves.publishedAt} >= now() - interval '30 days')::int`,
    }).from(schema.cves),
    runsPer('hour', now),
    runsPer('day', now),
  ])
  const runRows = [...hourRows, ...dayRows]

  const nowMs = now.getTime()
  const sources = (Object.keys(sourceStaleAfterMinutes) as SourceName[]).map((name) => {
    const row = rows.find(r => r.name === name)
    const last = row?.lastSuccessAt?.getTime() ?? null
    const mine = runRows.filter(r => r.source === name)
    const runs = mine.reduce((s, r) => s + r.runs, 0)
    const unit = historyUnit[name]
    return {
      name,
      lastSuccessAt: row?.lastSuccessAt ?? null,
      lastRunAt: row?.lastRunAt ?? null,
      itemsLastRun: row?.itemsLastRun ?? 0,
      failing: Boolean(row?.lastErrorAt && (!row.lastSuccessAt || row.lastErrorAt > row.lastSuccessAt)),
      stale: last === null || nowMs - last > sourceStaleAfterMinutes[name] * 60000,
      staleAfterMinutes: sourceStaleAfterMinutes[name],
      // Recent runs per hour or day. Whether each run worked, never the error text.
      history: {
        unit,
        buckets: fillRunBuckets(mine, unit, now),
        runs,
        ok: mine.reduce((s, r) => s + r.ok, 0),
        items: mine.reduce((s, r) => s + r.items, 0),
        avgMs: runs ? Math.round(mine.reduce((s, r) => s + Number(r.totalMs), 0) / runs) : null,
      },
    }
  })
  return { sources, counts }
}, publicCache('status', 60))
