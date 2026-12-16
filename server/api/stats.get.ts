import { and, gte, sql } from 'drizzle-orm'
import { resolveCveFilters } from '../../shared/cve-filters'
import { fillCountBuckets, fillSeverityBuckets, periodBuckets } from '../../shared/stats'
import { statsQuerySchema } from '../../shared/validation'
import { cveConditions } from '../utils/cve-query'
import { useDb, schema } from '../utils/db'

const topLimit = 10

// Aggregates for the public statistics page: counts only, no record data. Takes the
// same filters as the feed. The unfiltered view is cached for 10 minutes; filtered
// views run live so arbitrary search terms cannot fill the cache.
export default defineCachedEventHandler(async (event) => {
  const input = await getValidatedQuery(event, statsQuerySchema.parse)
  const db = useDb()
  const now = new Date()
  const period = periodBuckets(input.within, now)
  const f = { ...resolveCveFilters({ ...input, within: undefined }, now), publishedFrom: period.from, publishedBefore: null }
  const c = schema.cves

  const where = and(...cveConditions(input.q, f))!
  const kevWhere = and(...cveConditions(input.q, f, { published: false }), gte(c.kevAddedAt, period.starts[0]!))!
  const unit = sql.raw(`'${period.unit}'`)
  const bucket = sql<string>`to_char(date_trunc(${unit}, ${c.publishedAt} at time zone 'UTC'), 'YYYY-MM-DD')`
  const kevBucket = sql<string>`to_char(date_trunc(${unit}, ${c.kevAddedAt}::timestamp), 'YYYY-MM-DD')`

  const [seriesRows, [totals], kevRows, topVendors, topProducts, topCwes] = await Promise.all([
    db.select({ bucket, severity: c.cvssSeverity, count: sql<number>`count(*)::int` })
      .from(c).where(where).groupBy(bucket, c.cvssSeverity),

    db.select({
      cves: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) filter (where ${c.cvssSeverity} = 'CRITICAL')::int`,
      kev: sql<number>`count(*) filter (where ${c.kevAddedAt} is not null)::int`,
      ransomware: sql<number>`count(*) filter (where ${c.kevRansomware})::int`,
      epssHigh: sql<number>`count(*) filter (where ${c.epss} >= 0.1)::int`,
      unscored: sql<number>`count(*) filter (where ${c.cvssScore} is null)::int`,
      avgCvss: sql<number | null>`round(avg(${c.cvssScore})::numeric, 1)::float`,
    }).from(c).where(where),

    db.select({ bucket: kevBucket, count: sql<number>`count(*)::int` })
      .from(c).where(kevWhere).groupBy(kevBucket),

    // Vendor names as the CNA wrote them, folded to lower case for grouping; the most
    // common spelling is the one shown.
    db.execute<{ vendor: string, count: number }>(sql`
      select mode() within group (order by a->>'vendor') as vendor, count(distinct ${c.id})::int as count
      from ${c}, jsonb_array_elements(${c.affected}) a
      where ${where} and coalesce(trim(a->>'vendor'), '') not in ('', 'n/a', 'unknown')
      group by lower(trim(a->>'vendor'))
      order by count desc, vendor
      limit ${topLimit}
    `),

    db.execute<{ vendor: string, product: string, count: number }>(sql`
      select mode() within group (order by a->>'vendor') as vendor, mode() within group (order by a->>'product') as product,
        count(distinct ${c.id})::int as count
      from ${c}, jsonb_array_elements(${c.affected}) a
      where ${where} and coalesce(trim(a->>'product'), '') not in ('', 'n/a', 'unknown')
      group by lower(trim(coalesce(a->>'vendor', ''))), lower(trim(a->>'product'))
      order by count desc, product
      limit ${topLimit}
    `),

    db.execute<{ cwe: string, count: number }>(sql`
      select w as cwe, count(*)::int as count
      from ${c}, unnest(${c.cwes}) w
      where ${where} and w like 'CWE-%'
      group by w
      order by count desc, w
      limit ${topLimit}
    `),
  ])

  return {
    generatedAt: now.toISOString(),
    within: input.within,
    unit: period.unit,
    totals: { ...totals!, avgCvss: totals!.avgCvss === null ? null : Number(totals!.avgCvss) },
    series: fillSeverityBuckets(seriesRows, period.starts),
    kevSeries: fillCountBuckets(kevRows, period.starts),
    topVendors: topVendors.map(v => ({ vendor: v.vendor, count: Number(v.count) })),
    topProducts: topProducts.map(p => ({ vendor: p.vendor, product: p.product, count: Number(p.count) })),
    topCwes: topCwes.map(w => ({ cwe: w.cwe, count: Number(w.count) })),
  }
}, {
  maxAge: 600,
  name: 'stats',
  shouldBypassCache: event => Object.keys(getQuery(event)).length > 0,
})
