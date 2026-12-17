import { inArray, like } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { catalogKey, getCatalogProduct, listCatalog, productSlugsForCve, refreshCatalog } from '../../server/utils/catalog'
import { searchCves } from '../../server/utils/cve-feed'
import { schema, useDb } from '../../server/utils/db'
import { api, base, login } from './helpers'

// Talks to the database directly, like dispatch.test.ts:
//   NUXT_DATABASE_URL=postgres://... pnpm test:db
// The test vendor's name is unique per run, and its CVEs and catalog rows are removed after.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const tag = `zzcat${Date.now().toString(36)}`
const n = Date.now() % 100000
const ids = [`CVE-2094-${n}`, `CVE-2093-${n}`, `CVE-2092-${n}`]

run('product catalog', () => {
  const db = useDb()

  beforeAll(async () => {
    const base = { state: 'PUBLISHED', description: tag, haystack: tag, publishedAt: new Date() }
    await db.insert(schema.cves).values([
      // Two spellings of one product, a placeholder entry that has no key, and a vendor
      // written as "n/a".
      { ...base, id: ids[0]!, cvssSeverity: 'CRITICAL', affected: [
        { vendor: `${tag} Corp`, product: 'Widget_Server  Pro' },
        { vendor: 'n/a', product: 'n/a' },
      ] },
      { ...base, id: ids[1]!, kevAddedAt: '2026-12-01', affected: [{ vendor: `${tag} corp`, product: 'widget server pro' }] },
      // Another product whose slug base is the same as the first one's.
      { ...base, id: ids[2]!, affected: [{ vendor: `${tag} Corp`, product: 'Widget.Server Pro' }, { vendor: 'N/A', product: `${tag} tool` }] },
    ])
    await refreshCatalog()
  })

  afterAll(async () => {
    await db.delete(schema.cves).where(inArray(schema.cves.id, ids))
    await db.delete(schema.products).where(like(schema.products.key, `%${tag}%`))
  })

  it('computes the keys in the database and groups spellings of one product', async () => {
    const key = await catalogKey(`  ${tag} CORP `, 'Widget_Server   Pro')
    expect(key).toBe(`${tag} corp|widget server pro`)
    expect(await catalogKey('n/a', 'unknown')).toBeNull()
    expect(await catalogKey('n/a', 'Thing')).toBe('|thing')
    const rows = await db.select({ id: schema.cves.id, keys: schema.cves.productKeys }).from(schema.cves).where(inArray(schema.cves.id, ids))
    expect(rows.find(r => r.id === ids[0])?.keys).toEqual([key])
  })

  it('counts each product once per CVE and gives colliding names their own slug', async () => {
    const list = await listCatalog({ q: tag, sort: 'cves', page: 1 })
    const pro = list.items.find(p => p.key === `${tag} corp|widget server pro`)
    expect(pro).toMatchObject({ cveCount: 2, kevCount: 1, criticalCount: 1, slug: `${tag}-corp-widget-server-pro`, vendorSlug: `${tag}-corp` })
    const dotted = list.items.find(p => p.key === `${tag} corp|widget.server pro`)
    expect(dotted?.slug).toBe(`${tag}-corp-widget-server-pro-2`)
    const noVendor = list.items.find(p => p.key === `|${tag} tool`)
    expect(noVendor).toMatchObject({ vendor: '', vendorSlug: '', slug: `${tag}-tool` })
  })

  it('lists a product\'s CVEs live and links each affected entry to its page', async () => {
    const product = await getCatalogProduct(`${tag}-corp-widget-server-pro`)
    expect(product).not.toBeNull()
    const page = await searchCves({ page: 1 }, { productKey: product!.key })
    expect(page.items.map(i => i.id).sort()).toEqual([ids[0], ids[1]].sort())
    expect(await productSlugsForCve(ids[0]!)).toEqual([`${tag}-corp-widget-server-pro`, null])
  })

  it('keeps slugs and zeroes the counts of a product whose CVEs are gone', async () => {
    await db.delete(schema.cves).where(inArray(schema.cves.id, [ids[2]!]))
    await refreshCatalog()
    const dotted = await getCatalogProduct(`${tag}-corp-widget-server-pro-2`)
    expect(dotted).toMatchObject({ cveCount: 0 })
    const list = await listCatalog({ q: tag, sort: 'cves', page: 1 })
    expect(list.items.some(p => p.slug === dotted!.slug)).toBe(false)
    expect((await getCatalogProduct(`${tag}-corp-widget-server-pro`))?.cveCount).toBe(2)
  })
})

// Over HTTP: a catalog run must show at once on the cached public list, not after the
// cache's 10 minutes. Needs a live server, the database and a listed admin to run the task:
//   CVEWATCH_TEST_URL=http://localhost:3000 CVEWATCH_TEST_ADMIN=admin NUXT_DATABASE_URL=... pnpm test:db
const runLive = base && process.env.CVEWATCH_TEST_ADMIN && (process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL) ? describe : describe.skip

runLive('product catalog cache', () => {
  const db = useDb()
  const liveTag = `zzlive${Date.now().toString(36)}`
  const liveId = `CVE-2091-${n}`

  afterAll(async () => {
    await db.delete(schema.cves).where(inArray(schema.cves.id, [liveId]))
    await db.delete(schema.products).where(like(schema.products.key, `%${liveTag}%`))
  })

  it('drops the cached lists when the catalog task runs', async () => {
    const path = `/api/catalog/products?q=${liveTag}&sort=cves&page=1`
    await db.insert(schema.cves).values({ id: liveId, state: 'PUBLISHED', description: liveTag, haystack: liveTag, publishedAt: new Date(), affected: [{ vendor: `${liveTag} Corp`, product: 'Gadget' }] })
    // Not in the catalog before a run; this answer is now cached.
    expect((await (await api(null, path)).json()).total).toBe(0)

    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    expect(await (await api(admin, '/api/admin/tasks/maintenance:catalog', { method: 'POST' })).json()).toEqual({ result: 'ok' })

    const after = await (await api(null, path)).json() as { total: number, items: { key: string }[] }
    expect(after.total).toBe(1)
    expect(after.items[0]?.key).toBe(`${liveTag} corp|gadget`)
  })
})
