import { gte, sql } from 'drizzle-orm'
import { z } from 'zod'
import { trafficRanges } from '../../../../shared/admin'
import { requireAdmin, trafficWindow } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const query = z.object({ range: z.enum(trafficRanges).default('24h') })

const statusClasses = ['2xx', '3xx', '4xx', '5xx'] as const

// API traffic over a range: requests per hour or day and status class, plus totals.
// The routes behind it are paged in traffic/routes.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { range } = await getValidatedQuery(event, query.parse)
  const { buckets, stepMs, unit, end, since } = trafficWindow(range)
  const { apiUsage } = schema

  // The unit is inlined, not bound: a bound value in both SELECT and GROUP BY becomes two
  // different parameters and Postgres rejects the grouping. It comes from a fixed map.
  const bucket = sql<string>`to_char(date_trunc(${sql.raw(`'${unit}'`)}, ${apiUsage.hour} at time zone 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"')`
  const statusClass = sql<string>`(${apiUsage.status} / 100)::text || 'xx'`

  const rows = await useDb()
    .select({ bucket, statusClass, requests: sql<number>`sum(${apiUsage.requests})::int` })
    .from(apiUsage).where(gte(apiUsage.hour, since)).groupBy(bucket, statusClass)

  // One entry per bucket, oldest first, zeros where there was no traffic.
  const series = Array.from({ length: buckets }, (_, i) => {
    const at = new Date(end - (buckets - 1 - i) * stepMs).toISOString()
    const values = Object.fromEntries(statusClasses.map(c => [c, 0])) as Record<typeof statusClasses[number], number>
    for (const r of rows) {
      if (new Date(r.bucket).getTime() === new Date(at).getTime() && r.statusClass in values) {
        values[r.statusClass as typeof statusClasses[number]] += r.requests
      }
    }
    return { at, values }
  })

  const totals = series.reduce((t, b) => ({
    requests: t.requests + statusClasses.reduce((s, c) => s + b.values[c], 0),
    clientErrors: t.clientErrors + b.values['4xx'],
    serverErrors: t.serverErrors + b.values['5xx'],
  }), { requests: 0, clientErrors: 0, serverErrors: 0 })

  return { range, unit, series, totals }
})
