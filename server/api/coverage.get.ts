import { sql } from 'drizzle-orm'
import { completeFrom } from '../../shared/coverage'
import { publicCache } from '../utils/cache'
import { useDb, schema } from '../utils/db'
import { backfillDays } from '../utils/jobs'
import { coverageMarker } from '../utils/store'

const day = (v: string | Date | null | undefined) => (v ? new Date(v).toISOString().slice(0, 10) : null)

// The date ranges the stored data covers, per data set. Public counts only.
// Cached for 10 minutes: whole-table aggregates that move slowly.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const c = schema.cves
  const r = schema.releases
  const [[cve], [rel], runs, marker, [names]] = await Promise.all([
    db.select({
      firstIngest: sql<string | null>`min(${c.ingestedAt})`,
      records: sql<number>`count(*) filter (where ${c.state} = 'PUBLISHED')::int`,
      oldest: sql<string | null>`min(${c.publishedAt}) filter (where ${c.state} = 'PUBLISHED')`,
      newest: sql<string | null>`max(${c.publishedAt}) filter (where ${c.state} = 'PUBLISHED')`,
      kev: sql<number>`count(*) filter (where ${c.kevAddedAt} is not null)::int`,
      kevFrom: sql<string | null>`min(${c.kevAddedAt})`,
      kevTo: sql<string | null>`max(${c.kevAddedAt})`,
      ghsa: sql<number>`count(*) filter (where cardinality(${c.ghsaIds}) > 0 or ${c.id} like 'GHSA-%')::int`,
      ghsaFrom: sql<string | null>`min(${c.publishedAt}) filter (where cardinality(${c.ghsaIds}) > 0 or ${c.id} like 'GHSA-%')`,
      ghsaTo: sql<string | null>`max(${c.publishedAt}) filter (where cardinality(${c.ghsaIds}) > 0 or ${c.id} like 'GHSA-%')`,
      epss: sql<number>`count(*) filter (where ${c.epss} is not null)::int`,
    }).from(c),
    db.select({
      count: sql<number>`count(*)::int`,
      from: sql<string | null>`min(${r.publishedAt})`,
      to: sql<string | null>`max(${r.publishedAt})`,
    }).from(r),
    db.select({ name: schema.sources.name, at: schema.sources.lastSuccessAt }).from(schema.sources).where(sql`${schema.sources.name} in ('epss', 'names')`),
    db.select({ day: schema.sources.cursor }).from(schema.sources).where(sql`${schema.sources.name} = ${coverageMarker}`),
    db.select({ count: sql<number>`count(distinct ${schema.vulnNames.name})::int` }).from(schema.vulnNames),
  ])

  return {
    // Every CVE published on or after this day is stored. Until the first CVE List run
    // freezes it, an estimate from the oldest ingest time.
    completeFrom: marker[0]?.day ?? completeFrom(cve!.firstIngest ? new Date(cve!.firstIngest) : null, backfillDays()),
    cves: { count: cve!.records, from: day(cve!.oldest), to: day(cve!.newest) },
    kev: { count: cve!.kev, from: day(cve!.kevFrom), to: day(cve!.kevTo) },
    ghsa: { count: cve!.ghsa, from: day(cve!.ghsaFrom), to: day(cve!.ghsaTo) },
    epss: { count: cve!.epss, updated: day(runs.find(x => x.name === 'epss')?.at) },
    releases: { count: rel!.count, from: day(rel!.from), to: day(rel!.to) },
    names: { count: names!.count, updated: day(runs.find(x => x.name === 'names')?.at) },
  }
}, publicCache('coverage', 600))
