import { and, asc, desc, eq, gte, inArray, isNotNull, isNull, lt, lte, or, sql } from 'drizzle-orm'
import type { SQL } from 'drizzle-orm'
import { resolveCveFilters } from '../../../shared/cve-filters'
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
  const c = schema.cves
  const f = resolveCveFilters(input, new Date())
  if (f.score) {
    const inRange = and(gte(c.cvssScore, f.score.min), lte(c.cvssScore, f.score.max))!
    conditions.push(f.score.includeUnscored ? or(inRange, isNull(c.cvssScore))! : inRange)
  }
  if (f.epssMin !== null) conditions.push(gte(c.epss, f.epssMin))
  if (f.publishedFrom) conditions.push(gte(c.publishedAt, f.publishedFrom))
  if (f.publishedBefore) conditions.push(lt(c.publishedAt, f.publishedBefore))
  if (f.vendor) conditions.push(sql`exists (select 1 from jsonb_array_elements(${c.affected}) a where lower(trim(a->>'vendor')) = ${f.vendor})`)
  if (f.cwe) conditions.push(sql`${f.cwe} = any(${c.cwes})`)
  if (f.kevOnly) conditions.push(isNotNull(c.kevAddedAt))
  if (f.ransomwareOnly) conditions.push(eq(c.kevRansomware, true))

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
