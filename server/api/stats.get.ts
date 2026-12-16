import { and, gte, isNotNull, eq, sql } from 'drizzle-orm'
import { fillDays, fillWeeks, weekStart } from '../../shared/stats'
import { useDb, schema } from '../utils/db'

const days = 30
const weeks = 12

// Public aggregates for the status page charts. Counts only, no record data.
// Cached for 10 minutes: the numbers move slowly and the page is public.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const now = new Date()
  const since = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) - (days - 1) * 86400000)
  const weeksSince = new Date(weekStart(now).getTime() - (weeks - 1) * 7 * 86400000)

  const day = sql<string>`to_char(${schema.cves.publishedAt} at time zone 'UTC', 'YYYY-MM-DD')`
  const dailyRows = await db.select({
    day,
    severity: schema.cves.cvssSeverity,
    count: sql<number>`count(*)::int`,
  }).from(schema.cves)
    .where(and(eq(schema.cves.state, 'PUBLISHED'), gte(schema.cves.publishedAt, since)))
    .groupBy(day, schema.cves.cvssSeverity)

  const week = sql<string>`to_char(date_trunc('week', ${schema.cves.kevAddedAt}), 'YYYY-MM-DD')`
  const weeklyRows = await db.select({
    week,
    count: sql<number>`count(*)::int`,
  }).from(schema.cves)
    .where(and(isNotNull(schema.cves.kevAddedAt), gte(schema.cves.kevAddedAt, weeksSince.toISOString().slice(0, 10))))
    .groupBy(week)

  return {
    generatedAt: now.toISOString(),
    daily: fillDays(dailyRows, days, now),
    kevWeekly: fillWeeks(weeklyRows, weeks, now),
  }
}, { maxAge: 600, name: 'status-stats' })
