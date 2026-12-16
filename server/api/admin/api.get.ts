import { gte, sql } from 'drizzle-orm'
import { z } from 'zod'
import { requireAdmin } from '../../utils/admin'
import { useDb, schema } from '../../utils/db'

const ranges = {
  '24h': { buckets: 24, stepMs: 3600000, unit: 'hour' },
  '7d': { buckets: 7, stepMs: 86400000, unit: 'day' },
  '30d': { buckets: 30, stepMs: 86400000, unit: 'day' },
} as const

const query = z.object({ range: z.enum(['24h', '7d', '30d']).default('24h') })

const statusClasses = ['2xx', '3xx', '4xx', '5xx'] as const

// API traffic over a range: a series per status class and the busiest routes.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { range } = await getValidatedQuery(event, query.parse)
  const { buckets, stepMs, unit } = ranges[range]
  const db = useDb()
  const { apiUsage } = schema

  const end = Math.floor(Date.now() / stepMs) * stepMs
  const since = new Date(end - (buckets - 1) * stepMs)
  // The unit is inlined, not bound: a bound value in both SELECT and GROUP BY becomes two
  // different parameters and Postgres rejects the grouping. It comes from the fixed map above.
  const bucket = sql<string>`to_char(date_trunc(${sql.raw(`'${unit}'`)}, ${apiUsage.hour} at time zone 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"')`
  const statusClass = sql<string>`(${apiUsage.status} / 100)::text || 'xx'`

  const [seriesRows, routes] = await Promise.all([
    db.select({ bucket, statusClass, requests: sql<number>`sum(${apiUsage.requests})::int` })
      .from(apiUsage).where(gte(apiUsage.hour, since)).groupBy(bucket, statusClass),
    db.select({
      method: apiUsage.method,
      route: apiUsage.route,
      requests: sql<number>`sum(${apiUsage.requests})::int`,
      clientErrors: sql<number>`coalesce(sum(${apiUsage.requests}) filter (where ${apiUsage.status} between 400 and 499), 0)::int`,
      serverErrors: sql<number>`coalesce(sum(${apiUsage.requests}) filter (where ${apiUsage.status} >= 500), 0)::int`,
      avgMs: sql<number>`round(sum(${apiUsage.totalMs})::numeric / nullif(sum(${apiUsage.requests}), 0))::int`,
      maxMs: sql<number>`max(${apiUsage.maxMs})::int`,
    }).from(apiUsage).where(gte(apiUsage.hour, since))
      .groupBy(apiUsage.method, apiUsage.route)
      .orderBy(sql`sum(${apiUsage.requests}) desc`)
      .limit(100),
  ])

  // One entry per bucket, oldest first, zeros where there was no traffic.
  const series = Array.from({ length: buckets }, (_, i) => {
    const at = new Date(end - (buckets - 1 - i) * stepMs).toISOString()
    const values = Object.fromEntries(statusClasses.map(c => [c, 0])) as Record<typeof statusClasses[number], number>
    for (const r of seriesRows) {
      if (new Date(r.bucket).getTime() === new Date(at).getTime() && r.statusClass in values) {
        values[r.statusClass as typeof statusClasses[number]] += r.requests
      }
    }
    return { at, values }
  })

  // From the series, not the routes, which stop at the top 100.
  const totals = series.reduce((t, b) => ({
    requests: t.requests + statusClasses.reduce((s, c) => s + b.values[c], 0),
    clientErrors: t.clientErrors + b.values['4xx'],
    serverErrors: t.serverErrors + b.values['5xx'],
  }), { requests: 0, clientErrors: 0, serverErrors: 0 })

  return { range, unit, series, routes, totals }
})
