import { and, asc, desc, eq, gt, ilike, inArray, sql } from 'drizzle-orm'
import type { SQL } from 'drizzle-orm'
import { catalogPageSize, catalogSlugs } from '../../shared/catalog'
import type { CatalogProduct, CatalogSort } from '../../shared/catalog'
import { likeEscape } from '../../shared/cve-search'
import { clearPublicCache } from './cache'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

const p = schema.products
const c = schema.cves

const productColumns = {
  slug: p.slug,
  vendorSlug: p.vendorSlug,
  key: p.key,
  vendor: p.vendor,
  product: p.product,
  cveCount: p.cveCount,
  kevCount: p.kevCount,
  criticalCount: p.criticalCount,
  highCount: p.highCount,
  latestAt: p.latestAt,
}

type ProductRow = Pick<typeof p.$inferSelect, keyof typeof productColumns>

function toProduct(r: ProductRow): CatalogProduct {
  return { ...r, latestAt: r.latestAt ? r.latestAt.toISOString() : null }
}

// Rebuilds the catalog counts from the CVE records. One aggregate over every affected
// entry goes into a temporary table; rows whose numbers moved are updated, new keys get
// a row with a fresh slug, and keys no longer named by any record drop to zero (the row
// stays so its link keeps working). Runs in one transaction, so readers never see half.
export async function refreshCatalog(): Promise<{ products: number, added: number, updated: number, emptied: number }> {
  const started = Date.now()
  const result = await useDb().transaction(async (tx) => {
    await tx.execute(sql`create temp table catalog_agg on commit drop as
      select key,
        case when split_part(key, '|', 1) = '' then '' else left(mode() within group (order by vendor), 200) end as vendor,
        left(mode() within group (order by product), 200) as product,
        count(distinct id)::int as cve_count,
        (count(distinct id) filter (where kev))::int as kev_count,
        (count(distinct id) filter (where severity = 'CRITICAL'))::int as critical_count,
        (count(distinct id) filter (where severity = 'HIGH'))::int as high_count,
        max(published_at) as latest_at
      from (
        select ${c.id} as id, cvewatch_product_key(a->>'vendor', a->>'product') as key,
          btrim(a->>'vendor') as vendor, btrim(a->>'product') as product,
          ${c.kevAddedAt} is not null as kev, upper(${c.cvssSeverity}) as severity, ${c.publishedAt} as published_at
        from ${c}, jsonb_array_elements(${c.affected}) a
        where ${c.state} = 'PUBLISHED'
      ) e
      where key is not null
      group by key`)
    await tx.execute(sql`create index on catalog_agg (key)`)
    await tx.execute(sql`analyze catalog_agg`)

    const updated = await tx.execute(sql`update ${p} set
        vendor = a.vendor, product = a.product, cve_count = a.cve_count, kev_count = a.kev_count,
        critical_count = a.critical_count, high_count = a.high_count, latest_at = a.latest_at, updated_at = now()
      from catalog_agg a
      where ${p.key} = a.key and (${p.vendor}, ${p.product}, ${p.cveCount}, ${p.kevCount}, ${p.criticalCount}, ${p.highCount}, ${p.latestAt})
        is distinct from (a.vendor, a.product, a.cve_count, a.kev_count, a.critical_count, a.high_count, a.latest_at)`)
    const emptied = await tx.execute(sql`update ${p} set cve_count = 0, kev_count = 0, critical_count = 0, high_count = 0, updated_at = now()
      where ${p.cveCount} > 0 and not exists (select 1 from catalog_agg a where a.key = ${p.key})`)

    const fresh = await tx.execute<{ key: string, vendor: string, product: string, cve_count: number, kev_count: number, critical_count: number, high_count: number, latest_at: string | null }>(sql`
      select a.* from catalog_agg a where not exists (select 1 from ${p} where ${p.key} = a.key) order by a.cve_count desc, a.key`)
    let added = 0
    for (let i = 0; i < fresh.length; i += 1000) {
      const rows = await withSlugs(tx, fresh.slice(i, i + 1000))
      await tx.insert(p).values(rows)
      added += rows.length
    }
    const [counted] = await tx.execute<{ total: number }>(sql`select count(*)::int as total from catalog_agg`)
    return { products: Number(counted?.total ?? 0), added, updated: updated.count ?? 0, emptied: emptied.count ?? 0 }
  })
  // The cached lists would otherwise show the old counts (or an empty catalog after the
  // first deploy) for up to their maxAge. The product CVE feed reads live and stays.
  let cacheCleared = 0
  try {
    cacheCleared = await clearPublicCache(['catalog-products', 'catalog-product', 'catalog-vendor', 'sitemap-products'])
  }
  catch (error) {
    logger.warn('catalog cache not cleared', { error: errorMessage(error) })
  }
  logger.info('catalog refreshed', { ...result, cacheCleared, durationMs: Date.now() - started })
  return result
}

// Gives each new row a slug no other row has: the base from catalogSlugs, then -2, -3 ...
// The bases already used (with or without a number) are read once per batch.
async function withSlugs(tx: Tx, rows: { key: string, vendor: string, product: string, cve_count: number, kev_count: number, critical_count: number, high_count: number, latest_at: string | null }[]) {
  const planned = rows.map(r => ({ row: r, ...catalogSlugs(r.vendor, r.product) }))
  const bases = [...new Set(planned.map(x => x.slug))]
  const list = sql.join(bases.map(b => sql`${b}`), sql`, `)
  const taken = new Set((await tx.execute<{ slug: string }>(sql`select ${p.slug} as slug from ${p}
    where ${p.slug} in (${list}) or regexp_replace(${p.slug}, '-[0-9]+$', '') in (${list})`)).map(r => r.slug))
  return planned.map(({ row, slug, vendorSlug }) => {
    let candidate = slug
    for (let n = 2; taken.has(candidate); n++) candidate = `${slug}-${n}`
    taken.add(candidate)
    return {
      key: row.key,
      slug: candidate,
      vendorSlug,
      vendor: row.vendor,
      product: row.product,
      cveCount: row.cve_count,
      kevCount: row.kev_count,
      criticalCount: row.critical_count,
      highCount: row.high_count,
      latestAt: row.latest_at ? new Date(row.latest_at) : null,
    }
  })
}

export interface CatalogListInput {
  q?: string
  sort: CatalogSort
  page: number
  vendorSlug?: string
}

// One page of the catalog. Every word of `q` has to occur in the key (vendor and product);
// the trigram index serves each. Products whose CVEs are all gone are left out.
export async function listCatalog(input: CatalogListInput) {
  const conditions: SQL[] = [gt(p.cveCount, 0)]
  if (input.vendorSlug !== undefined) conditions.push(eq(p.vendorSlug, input.vendorSlug))
  for (const term of (input.q ?? '').toLowerCase().split(/[\s|/]+/).filter(Boolean).slice(0, 6)) {
    conditions.push(ilike(p.key, `%${likeEscape(term)}%`))
  }
  const orderBy: SQL[] = {
    cves: [desc(p.cveCount)],
    kev: [desc(p.kevCount), desc(p.cveCount)],
    recent: [sql`${p.latestAt} desc nulls last`],
    name: [asc(p.product), asc(p.vendor)],
  }[input.sort]
  const where = and(...conditions)
  const db = useDb()
  const [rows, [counted]] = await Promise.all([
    db.select(productColumns).from(p).where(where).orderBy(...orderBy, asc(p.key))
      .limit(catalogPageSize).offset((input.page - 1) * catalogPageSize),
    db.select({ total: sql<number>`count(*)::int` }).from(p).where(where),
  ])
  return { items: rows.map(toProduct), total: counted!.total, page: input.page, pageSize: catalogPageSize }
}

// One catalog entry, or null for an unknown slug.
export async function getCatalogProduct(slug: string): Promise<CatalogProduct | null> {
  const [row] = await useDb().select(productColumns).from(p).where(eq(p.slug, slug))
  return row ? toProduct(row) : null
}

// A vendor's name and totals; null when none of its products has CVEs. The CVE counts
// are distinct records across all its products (one Windows CVE names dozens of them).
export async function getCatalogVendor(vendorSlug: string) {
  if (!vendorSlug) return null
  const db = useDb()
  const [row] = await db.select({
    vendor: sql<string>`mode() within group (order by ${p.vendor})`,
    products: sql<number>`count(*)::int`,
  }).from(p).where(and(eq(p.vendorSlug, vendorSlug), gt(p.cveCount, 0)))
  if (!row || row.products === 0) return null
  const [totals] = await db.select({
    cves: sql<number>`count(*)::int`,
    kev: sql<number>`(count(*) filter (where ${c.kevAddedAt} is not null))::int`,
  }).from(c).where(and(eq(c.state, 'PUBLISHED'), sql`${c.productKeys} && array(select ${p.key} from ${p} where ${p.vendorSlug} = ${vendorSlug})`))
  return { vendorSlug, ...row, cves: totals?.cves ?? 0, kev: totals?.kev ?? 0 }
}

// The catalog slug of each affected entry of one CVE, by its position in `affected`,
// so the CVE page links a product to its catalog page. Keys come from the database.
export async function productSlugsForCve(cveId: string): Promise<(string | null)[]> {
  const rows = await useDb().execute<{ ord: number, slug: string | null }>(sql`
    select e.ord::int as ord, pr.slug
    from ${c}, jsonb_array_elements(${c.affected}) with ordinality e(a, ord)
    left join ${p} pr on pr.key = cvewatch_product_key(e.a->>'vendor', e.a->>'product')
    where ${c.id} = ${cveId}
    order by e.ord`)
  return rows.map(r => r.slug ?? null)
}

// The catalog key the database gives a vendor and product name (null for no usable name).
export async function catalogKey(vendor: string, product: string): Promise<string | null> {
  const [row] = await useDb().execute<{ key: string | null }>(sql`select cvewatch_product_key(${vendor}, ${product}) as key`)
  return row?.key ?? null
}

// Catalog rows for a set of keys, for the inventory page.
export async function catalogByKeys(keys: string[]): Promise<Map<string, CatalogProduct>> {
  if (!keys.length) return new Map()
  const rows = await useDb().select(productColumns).from(p).where(inArray(p.key, keys))
  return new Map(rows.map(r => [r.key, toProduct(r)]))
}

// Slugs and counts for the sitemap, busiest first.
export async function sitemapProducts(minCves: number, limit: number) {
  return await useDb().select({ slug: p.slug, vendorSlug: p.vendorSlug, updatedAt: p.updatedAt }).from(p)
    .where(sql`${p.cveCount} >= ${minCves}`).orderBy(desc(p.cveCount), asc(p.slug)).limit(limit)
}
