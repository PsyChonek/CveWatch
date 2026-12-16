import { and, gte, isNotNull, eq, sql } from 'drizzle-orm'
import { fillDays, fillWeeks, weekStart } from '../../shared/stats'
import { useDb, schema } from '../utils/db'

const days = 30
const weeks = 12
const topLimit = 8

// Public aggregates for the status page charts. Counts only, no record data.
// Cached for 10 minutes: the numbers move slowly and the page is public.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const now = new Date()
  const since = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) - (days - 1) * 86400000)
  const weeksSince = new Date(weekStart(now).getTime() - (weeks - 1) * 7 * 86400000)
  const c = schema.cves
  const r = schema.releases

  const day = sql<string>`to_char(${c.publishedAt} at time zone 'UTC', 'YYYY-MM-DD')`
  const week = sql<string>`to_char(date_trunc('week', ${c.kevAddedAt}), 'YYYY-MM-DD')`

  const [dailyRows, weeklyRows, [cveFacts], [releaseFacts], topVendors, topCwes] = await Promise.all([
    db.select({
      day,
      severity: c.cvssSeverity,
      count: sql<number>`count(*)::int`,
    }).from(c)
      .where(and(eq(c.state, 'PUBLISHED'), gte(c.publishedAt, since)))
      .groupBy(day, c.cvssSeverity),

    db.select({
      week,
      count: sql<number>`count(*)::int`,
    }).from(c)
      .where(and(isNotNull(c.kevAddedAt), gte(c.kevAddedAt, weeksSince.toISOString().slice(0, 10))))
      .groupBy(week),

    db.select({
      cveRecords: sql<number>`count(*) filter (where ${c.id} like 'CVE-%')::int`,
      published24h: sql<number>`count(*) filter (where ${c.publishedAt} > now() - interval '24 hours')::int`,
      rejected: sql<number>`count(*) filter (where ${c.state} = 'REJECTED')::int`,
      kevTotal: sql<number>`count(*) filter (where ${c.kevAddedAt} is not null)::int`,
      kevAdded30: sql<number>`count(*) filter (where ${c.kevAddedAt} >= current_date - 30)::int`,
      kevRansomware: sql<number>`count(*) filter (where ${c.kevRansomware})::int`,
      kevDueSoon: sql<number>`count(*) filter (where ${c.kevDueDate} between current_date and current_date + 14)::int`,
      ghsaLinked: sql<number>`count(*) filter (where ${c.id} like 'CVE-%' and cardinality(${c.ghsaIds}) > 0)::int`,
      ghsaOnly: sql<number>`count(*) filter (where ${c.id} like 'GHSA-%')::int`,
      epssScored: sql<number>`count(*) filter (where ${c.epss} is not null)::int`,
      epssHigh: sql<number>`count(*) filter (where ${c.epss} >= 0.1)::int`,
    }).from(c),

    db.select({
      releases: sql<number>`count(*)::int`,
      repos: sql<number>`count(distinct ${r.repo})::int`,
      week: sql<number>`count(*) filter (where ${r.publishedAt} > now() - interval '7 days')::int`,
      withCve: sql<number>`count(*) filter (where cardinality(${r.cveIds}) > 0)::int`,
    }).from(r),

    // Vendor names as the CNA wrote them, folded to lower case for grouping; the most
    // common spelling is the one shown.
    db.execute<{ vendor: string, count: number }>(sql`
      select mode() within group (order by a->>'vendor') as vendor, count(distinct ${c.id})::int as count
      from ${c}, jsonb_array_elements(${c.affected}) a
      where ${c.state} = 'PUBLISHED' and ${c.publishedAt} >= ${since.toISOString()}
        and coalesce(trim(a->>'vendor'), '') not in ('', 'n/a', 'unknown')
      group by lower(trim(a->>'vendor'))
      order by count desc, vendor
      limit ${topLimit}
    `),

    db.execute<{ cwe: string, count: number }>(sql`
      select w as cwe, count(*)::int as count
      from ${c}, unnest(${c.cwes}) w
      where ${c.state} = 'PUBLISHED' and ${c.publishedAt} >= ${since.toISOString()}
        and w like 'CWE-%'
      group by w
      order by count desc, w
      limit ${topLimit}
    `),
  ])

  return {
    generatedAt: now.toISOString(),
    daily: fillDays(dailyRows, days, now),
    kevWeekly: fillWeeks(weeklyRows, weeks, now),
    facts: {
      cvelist: { records: cveFacts!.cveRecords, published24h: cveFacts!.published24h, rejected: cveFacts!.rejected },
      kev: { total: cveFacts!.kevTotal, added30: cveFacts!.kevAdded30, ransomware: cveFacts!.kevRansomware, dueSoon: cveFacts!.kevDueSoon },
      ghsa: { linked: cveFacts!.ghsaLinked, only: cveFacts!.ghsaOnly },
      releases: { releases: releaseFacts!.releases, repos: releaseFacts!.repos, week: releaseFacts!.week, withCve: releaseFacts!.withCve },
      epss: { scored: cveFacts!.epssScored, high: cveFacts!.epssHigh },
    },
    topVendors: topVendors.map(v => ({ vendor: v.vendor, count: Number(v.count) })),
    topCwes: topCwes.map(w => ({ cwe: w.cwe, count: Number(w.count) })),
  }
}, { maxAge: 600, name: 'status-stats' })
