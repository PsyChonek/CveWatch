import { and, asc, desc, sql } from 'drizzle-orm'
import type { SQL } from 'drizzle-orm'
import { resolveCveFilters } from '../../../shared/cve-filters'
import { cveSearchSchema } from '../../../shared/validation'
import { cveConditions } from '../../utils/cve-query'
import { useDb, schema } from '../../utils/db'

const pageSize = 50

export default defineEventHandler(async (event) => {
  const input = await getValidatedQuery(event, cveSearchSchema.parse)
  const c = schema.cves
  const f = resolveCveFilters(input, new Date())
  const conditions = cveConditions(input.q, f)

  const byDate = desc(c.publishedAt)
  const orderBy: SQL[] = {
    published: [byDate],
    cvss: [sql`${c.cvssScore} desc nulls last`, byDate],
    epss: [sql`${c.epss} desc nulls last`, byDate],
    kev: [sql`${c.kevAddedAt} desc nulls last`, byDate],
  }[f.sort]
  orderBy.push(asc(c.id))
  const rows = await useDb().select({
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
  }).from(schema.cves).where(and(...conditions)).orderBy(...orderBy).limit(pageSize + 1).offset((input.page - 1) * pageSize)
  return {
    hasMore: rows.length > pageSize,
    items: rows.slice(0, pageSize).map(r => ({
      ...r,
      description: r.description.slice(0, 240),
      affected: r.affected.slice(0, 3).map(a => ({ vendor: a.vendor, product: a.product })),
    })),
  }
})
