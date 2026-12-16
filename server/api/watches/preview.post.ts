import { and, desc, eq, gte, or, sql } from 'drizzle-orm'
import { previewInputSchema } from '../../../shared/validation'
import { namesByCve } from '../../utils/cve-query'
import { useDb, schema } from '../../utils/db'
import { matchCve, prefilterTerms } from '../../utils/matcher'
import { toMatchable } from '../../utils/store'

function likePattern(term: string): string {
  return `%${term.replace(/[\\%_]/g, m => `\\${m}`)}%`
}

// Shows what a watch would have caught over the last N days. Public, so the
// landing page can demo it without an account.
export default defineEventHandler(async (event) => {
  const input = await readValidatedBody(event, previewInputSchema.parse)
  const since = new Date(Date.now() - input.days * 24 * 3600 * 1000)
  const terms = prefilterTerms(input.rules).map(likePattern)
  const repos = input.rules.filter(r => r.type === 'repo').map(r => likePattern(`github.com/${r.value}`))
  const textConditions = [
    ...terms.map(t => sql`${schema.cves.haystack} ilike ${t}`),
    ...repos.map(r => sql`${schema.cves.references}::text ilike ${r}`),
  ]
  if (!textConditions.length) return { total: 0, items: [] }

  const rows = await useDb().select().from(schema.cves).where(and(
    eq(schema.cves.state, 'PUBLISHED'),
    or(gte(schema.cves.publishedAt, since), gte(schema.cves.kevAddedAt, since.toISOString().slice(0, 10))),
    or(...textConditions),
  )).orderBy(desc(schema.cves.publishedAt)).limit(3000)

  const matched = []
  for (const row of rows) {
    const result = matchCve(input.rules, input.filters, toMatchable(row))
    if (result.matched) matched.push({ row, by: result.by })
  }
  const shown = matched.slice(0, 100)
  const names = await namesByCve(shown.map(m => m.row.id))
  return {
    total: matched.length,
    items: shown.map(({ row, by }) => ({
      id: row.id,
      title: row.title,
      description: row.description.slice(0, 280),
      publishedAt: row.publishedAt,
      cvssScore: row.cvssScore,
      cvssSeverity: row.cvssSeverity,
      kevAddedAt: row.kevAddedAt,
      epss: row.epss,
      matchedBy: by,
      names: names.get(row.id) ?? [],
    })),
  }
})
