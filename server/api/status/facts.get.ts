import { sql } from 'drizzle-orm'
import { publicCache } from '../../utils/cache'
import { useDb, schema } from '../../utils/db'

// A few counts from each source's own data, for the source cards on the status page.
// Whole-table counts, so cached for 10 minutes.
export default defineCachedEventHandler(async () => {
  const db = useDb()
  const c = schema.cves
  const r = schema.releases
  const n = schema.vulnNames
  const [[cve], [rel], [names]] = await Promise.all([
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
    db.select({
      names: sql<number>`count(distinct ${n.name})::int`,
      cves: sql<number>`count(distinct ${n.cveId})::int`,
    }).from(n),
  ])
  return {
    cvelist: { records: cve!.cveRecords, published24h: cve!.published24h, rejected: cve!.rejected },
    kev: { total: cve!.kevTotal, added30: cve!.kevAdded30, ransomware: cve!.kevRansomware, dueSoon: cve!.kevDueSoon },
    ghsa: { linked: cve!.ghsaLinked, only: cve!.ghsaOnly },
    releases: { releases: rel!.releases, repos: rel!.repos, week: rel!.week, withCve: rel!.withCve },
    epss: { scored: cve!.epssScored, high: cve!.epssHigh },
    names: { names: names!.names, cves: names!.cves },
  }
}, publicCache('status-facts', 600))
