import { gte, sql } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize, routeSorts, trafficRanges } from '../../../../shared/admin'
import { pageQuery, pageWindow, requireAdmin, trafficWindow } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const query = z.object({
  ...pageQuery,
  range: z.enum(trafficRanges).default('24h'),
  sort: z.enum(routeSorts).default('requests'),
})

// Requests per method and normalized route over a range, paged and sortable.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, dir, range, sort } = await getValidatedQuery(event, query.parse)
  const { since } = trafficWindow(range)
  const { apiUsage } = schema
  const db = useDb()

  const requests = sql<number>`sum(${apiUsage.requests})::int`
  const clientErrors = sql<number>`coalesce(sum(${apiUsage.requests}) filter (where ${apiUsage.status} between 400 and 499), 0)::int`
  const serverErrors = sql<number>`coalesce(sum(${apiUsage.requests}) filter (where ${apiUsage.status} >= 500), 0)::int`
  const avgMs = sql<number>`round(sum(${apiUsage.totalMs})::numeric / nullif(sum(${apiUsage.requests}), 0))::int`
  const maxMs = sql<number>`max(${apiUsage.maxMs})::int`
  const column = { route: sql`${apiUsage.route}`, requests, clientErrors, serverErrors, avgMs, maxMs }[sort]
  const { limit, offset } = pageWindow(page)

  const [items, [total]] = await Promise.all([
    db.select({ method: apiUsage.method, route: apiUsage.route, requests, clientErrors, serverErrors, avgMs, maxMs })
      .from(apiUsage).where(gte(apiUsage.hour, since))
      .groupBy(apiUsage.method, apiUsage.route)
      // Inlined, not bound: it is one of two fixed words.
      .orderBy(sql`${column} ${sql.raw(dir)}, ${apiUsage.route}, ${apiUsage.method}`)
      .limit(limit).offset(offset),
    db.select({ count: sql<number>`count(distinct (${apiUsage.method}, ${apiUsage.route}))::int` })
      .from(apiUsage).where(gte(apiUsage.hour, since)),
  ])
  return { items, total: total?.count ?? 0, page, pageSize: adminPageSize }
})
