import { sql } from 'drizzle-orm'
import { likeEscape } from '../../shared/cve-search'
import { productSuggestSchema } from '../../shared/validation'
import { publicCache } from '../utils/cache'
import { useDb, schema } from '../utils/db'

// Vendor and product names as CVE records spell them, for the feed's filter fields.
// The trigram index narrows the records first, so this stays cheap per keystroke, and
// the cache answers the common prefixes ("micro", "apache") without a query.
export default defineCachedEventHandler(async (event) => {
  const input = await getValidatedQuery(event, productSuggestSchema.parse)
  const c = schema.cves
  const like = (v: string) => `%${likeEscape(v.toLowerCase())}%`
  const field = input.field === 'vendor' ? sql`a->>'vendor'` : sql`a->>'product'`
  // The product list follows the vendors already chosen.
  const vendors = input.vendor ?? []
  const vendor = vendors.length ? sql`and (${sql.join(vendors.map(v => sql`a->>'vendor' ilike ${like(v)}`), sql` or `)})` : sql``
  const rows = await useDb().execute<{ value: string, vendor: string, count: number }>(sql`
    select mode() within group (order by ${field}) as value, mode() within group (order by a->>'vendor') as vendor,
      count(distinct ${c.id})::int as count
    from ${c}, jsonb_array_elements(${c.affected}) a
    where ${c.state} = 'PUBLISHED' and ${c.haystack} ilike ${like(input.q)}
      and ${field} ilike ${like(input.q)} ${vendor}
      and coalesce(trim(${field}), '') not in ('', 'n/a', 'unknown')
    group by lower(trim(${field}))
    order by lower(trim(${field})) like ${`${likeEscape(input.q.toLowerCase())}%`} desc, count desc
    limit 12`)
  return rows.map(r => ({ value: r.value, vendor: r.vendor, count: Number(r.count) }))
}, publicCache('products', 300))
