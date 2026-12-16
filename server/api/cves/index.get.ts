import { and, desc, eq, inArray, isNotNull, or, sql } from 'drizzle-orm'
import { nicknameIds } from '../../../shared/nicknames'
import { cveSearchSchema } from '../../../shared/validation'
import { useDb, schema } from '../../utils/db'

const pageSize = 50

export default defineEventHandler(async (event) => {
  const input = await getValidatedQuery(event, cveSearchSchema.parse)
  const conditions = [eq(schema.cves.state, 'PUBLISHED'), isNotNull(schema.cves.publishedAt)]
  if (input.q) {
    const q = input.q.toUpperCase()
    if (/^(CVE-\d{4}-\d{4,7}|GHSA-[\w-]+)$/.test(q)) conditions.push(eq(schema.cves.id, q))
    else {
      const text = sql`${schema.cves.haystack} ilike ${`%${input.q.toLowerCase().replace(/[\\%_]/g, m => `\\${m}`)}%`}`
      // Nicknames like NemesIIS are not in the records, so add their CVEs by id.
      const ids = nicknameIds(input.q)
      conditions.push(ids.length ? or(text, inArray(schema.cves.id, ids))! : text)
    }
  }
  if (input.severity) conditions.push(eq(schema.cves.cvssSeverity, input.severity))
  if (input.kev) conditions.push(isNotNull(schema.cves.kevAddedAt))
  const orderBy = input.kev ? desc(schema.cves.kevAddedAt) : desc(schema.cves.publishedAt)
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
  }).from(schema.cves).where(and(...conditions)).orderBy(orderBy).limit(pageSize + 1).offset((input.page - 1) * pageSize)
  return {
    hasMore: rows.length > pageSize,
    items: rows.slice(0, pageSize).map(r => ({
      ...r,
      description: r.description.slice(0, 240),
      affected: r.affected.slice(0, 3).map(a => ({ vendor: a.vendor, product: a.product })),
    })),
  }
})
