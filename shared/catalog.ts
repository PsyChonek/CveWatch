import { normalizeText } from './text'
import type { Ecosystem, WatchRule } from './types'

// The product catalog: every vendor and product the CVE records name, one entry per
// normalized pair. The key is "vendor|product", lower-cased with whitespace collapsed,
// and only the database computes it (cvewatch_product_key, migration 0016): JavaScript
// lower-cases some letters differently (Turkish dotted I) and has other ideas of
// whitespace, so a second implementation here would drift. A product without a usable
// name has no key; a vendor that is missing or a placeholder ("n/a") becomes ''.

// "Microsoft Exchange Server 2019" -> "microsoft-exchange-server-2019". Accents are
// dropped, anything else outside a-z and 0-9 becomes one hyphen.
export function slugPart(value: string): string {
  return value.normalize('NFKD').replace(/\p{M}+/gu, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60).replace(/-+$/, '')
}

// The base slug of a catalog entry and of its vendor. A product named after its vendor
// ("Microsoft Exchange Server" by Microsoft) is not repeated: microsoft-exchange-server.
// Catalog rows keep the slug they got first, with -2, -3 ... when the base was taken,
// so a link never breaks when a later record spells the name differently.
export function catalogSlugs(vendor: string, product: string): { slug: string, vendorSlug: string } {
  const v = slugPart(vendor)
  let p = slugPart(product)
  if (v && p.startsWith(`${v}-`)) p = p.slice(v.length + 1)
  if (p === v) p = ''
  return { slug: [v, p].filter(Boolean).join('-') || 'product', vendorSlug: v }
}

// Sort orders of the public catalog list.
export const catalogSorts = ['cves', 'kev', 'recent', 'name'] as const
export type CatalogSort = typeof catalogSorts[number]
export const catalogPageSize = 50
// Products with fewer CVEs stay reachable but are left out of the sitemap, so search
// engines are not asked to index thousands of near-empty pages.
export const sitemapMinCves = 3

export interface CatalogProduct {
  slug: string
  vendorSlug: string
  key: string
  vendor: string
  product: string
  cveCount: number
  kevCount: number
  criticalCount: number
  highCount: number
  latestAt: string | null
}

// What a team says it runs (inventory_items). A product item points at a catalog key;
// a package item names an ecosystem package. Versions are the ones the team runs.
export const inventoryKinds = ['product', 'package'] as const
export type InventoryKind = typeof inventoryKinds[number]

export interface InventoryItemInput {
  kind: InventoryKind
  vendor?: string
  product?: string
  ecosystem?: Ecosystem
  name?: string
  versions?: string[]
  note?: string | null
}

export interface InventoryItem {
  id: string
  kind: InventoryKind
  key: string
  vendor: string
  product: string
  ecosystem: Ecosystem | null
  versions: string[]
  note: string | null
}

// The stored identity of a package item, unique per team. A product item's identity is
// "product:" plus its catalog key, which the server asks the database for.
export function packageKey(ecosystem: Ecosystem, name: string): string {
  return `${ecosystem}:${name.trim().toLowerCase()}`
}

// The watch rule an inventory item suggests. Product rules match whole terms, so the
// rule also catches "exchange server 2019" for "exchange server": broader, never narrower.
export function inventoryRule(item: Pick<InventoryItem, 'kind' | 'vendor' | 'product' | 'ecosystem' | 'versions'>): WatchRule | null {
  const versions = item.versions.length ? { versions: item.versions } : {}
  if (item.kind === 'package') return item.ecosystem && item.product ? { type: 'package', ecosystem: item.ecosystem, name: item.product, ...versions } : null
  return item.product ? { type: 'product', product: item.product, ...(item.vendor ? { vendor: item.vendor } : {}), ...versions } : null
}

// Whether a rule already stands for the item, so the watch form does not suggest it
// twice. Compared by name only: a different version list is still the same thing.
export function ruleCoversItem(rule: WatchRule, item: Pick<InventoryItem, 'kind' | 'vendor' | 'product' | 'ecosystem'>): boolean {
  if (item.kind === 'package') {
    return rule.type === 'package' && rule.ecosystem === item.ecosystem && rule.name.toLowerCase() === item.product.toLowerCase()
  }
  if (rule.type !== 'product') return false
  return normalizeText(rule.product) === normalizeText(item.product)
    && normalizeText(rule.vendor ?? '') === normalizeText(item.vendor)
}

// Text safe inside <script type="application/ld+json">: JSON.stringify leaves "</script>"
// alone, and product names come from third-party CVE records.
export function jsonLd(value: unknown): string {
  return JSON.stringify(value).replace(/</g, '\\u003c')
}
