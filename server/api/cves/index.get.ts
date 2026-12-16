import { and, asc, desc, sql } from 'drizzle-orm'
import type { SQL } from 'drizzle-orm'
import { resolveCveFilters } from '../../../shared/cve-filters'
import { feedPageSize as pageSize } from '../../../shared/paging'
import { cveSearchSchema } from '../../../shared/validation'
import { publicCache } from '../../utils/cache'
import { cveConditions, cveRank, namesByCve } from '../../utils/cve-query'
import { useDb, schema } from '../../utils/db'

// The public feed. Cached per query string for a minute: the CVE List lands every
// 5 minutes, and the home page alone asks for two feeds on every visit.
export default defineCachedEventHandler(async (event) => {
  const input = await getValidatedQuery(event, cveSearchSchema.parse)
  const c = schema.cves
  const f = resolveCveFilters(input, new Date())
  const conditions = cveConditions(input.q, f)

  const byDate = desc(c.publishedAt)
  const rank = cveRank(input.q)
  const orderBy: SQL[] = {
    // Ties go to what matters more: exploited first, then by score.
    relevance: rank ? [sql`${rank} desc`, sql`${c.kevAddedAt} is not null desc`, sql`${c.cvssScore} desc nulls last`, byDate] : [byDate],
    published: [byDate],
    cvss: [sql`${c.cvssScore} desc nulls last`, byDate],
    epss: [sql`${c.epss} desc nulls last`, byDate],
    kev: [sql`${c.kevAddedAt} desc nulls last`, byDate],
  }[f.sort]
  orderBy.push(asc(c.id))
  const db = useDb()
  const where = and(...conditions)
  const [rows, [counted]] = await Promise.all([db.select({
    id: schema.cves.id,
    title: schema.cves.title,
    description: schema.cves.description,
    publishedAt: schema.cves.publishedAt,
    cvssScore: schema.cves.cvssScore,
    cvssSeverity: schema.cves.cvssSeverity,
    kevAddedAt: schema.cves.kevAddedAt,
    kevDueDate: schema.cves.kevDueDate,
    kevRansomware: schema.cves.kevRansomware,
    epss: schema.cves.epss,
    affected: schema.cves.affected,
  }).from(schema.cves).where(where).orderBy(...orderBy).limit(pageSize + 1).offset((input.page - 1) * pageSize),
  db.select({ total: sql<number>`count(*)::int` }).from(schema.cves).where(where),
  ])
  const page = rows.slice(0, pageSize)
  const names = await namesByCve(page.map(r => r.id))
  return {
    total: counted!.total,
    page: input.page,
    pageSize,
    hasMore: rows.length > pageSize,
    items: page.map(r => ({
      ...r,
      names: names.get(r.id) ?? [],
      description: r.description.slice(0, 240),
      affected: r.affected.slice(0, 3).map(a => ({ vendor: a.vendor, product: a.product })),
    })),
  }
}, publicCache('cves', 60))
