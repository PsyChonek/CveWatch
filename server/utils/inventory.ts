import { and, asc, count, eq } from 'drizzle-orm'
import { packageKey } from '../../shared/catalog'
import type { CatalogProduct, InventoryItem } from '../../shared/catalog'
import type { InventoryItemBody } from '../../shared/validation'
import { notFound, isUuid } from './auth'
import { catalogByKeys, catalogKey } from './catalog'
import { useDb, schema } from './db'
import { teamEntitlements } from './entitlements'
import { watchesCovering } from './inventory-coverage'

type Row = typeof schema.inventoryItems.$inferSelect

function toItem(r: Row): InventoryItem {
  return { id: r.id, kind: r.kind, key: r.key, vendor: r.vendor, product: r.product, ecosystem: r.ecosystem, versions: r.versions, note: r.note }
}

export interface InventoryView extends InventoryItem {
  catalog: CatalogProduct | null
  watches: { id: string, name: string, enabled: boolean }[]
}

// The team's inventory with each product's catalog entry (counts and page) and the
// watches that cover each item.
export async function listInventory(teamId: string): Promise<InventoryView[]> {
  const db = useDb()
  const [rows, watches] = await Promise.all([
    db.select().from(schema.inventoryItems).where(eq(schema.inventoryItems.teamId, teamId))
      .orderBy(asc(schema.inventoryItems.kind), asc(schema.inventoryItems.product), asc(schema.inventoryItems.vendor)),
    db.select({ id: schema.watches.id, name: schema.watches.name, enabled: schema.watches.enabled, rules: schema.watches.rules })
      .from(schema.watches).where(eq(schema.watches.teamId, teamId)),
  ])
  const items = rows.map(toItem)
  const catalog = await catalogByKeys(items.filter(i => i.kind === 'product').map(i => i.key.slice('product:'.length)))
  return items.map(item => ({
    ...item,
    catalog: item.kind === 'product' ? catalog.get(item.key.slice('product:'.length)) ?? null : null,
    watches: watchesCovering(item, watches),
  }))
}

// An item of the team, or a 404 for anything else, another team's item included.
export async function ownedInventoryItem(teamId: string, id: string) {
  if (!isUuid(id)) notFound()
  const [row] = await useDb().select().from(schema.inventoryItems)
    .where(and(eq(schema.inventoryItems.id, id), eq(schema.inventoryItems.teamId, teamId)))
  return row ?? notFound()
}

export function inventoryLimitError(limit: number) {
  return createError({ statusCode: 422, statusMessage: `A team can have at most ${limit} inventory items` })
}

// Adds items the team does not have yet (same product or package means same item) and
// returns how many were added and skipped. Counts and inserts under a row lock on the
// team, so concurrent requests cannot pass the plan's limit; a batch that would go over
// it adds nothing.
export async function addInventoryItems(teamId: string, userId: string, items: InventoryItemBody[]) {
  const values: (typeof schema.inventoryItems.$inferInsert)[] = []
  const seen = new Set<string>()
  for (const item of items) {
    let row: typeof schema.inventoryItems.$inferInsert
    if (item.kind === 'package') {
      row = { teamId, userId, kind: 'package', key: packageKey(item.ecosystem, item.name), vendor: '', product: item.name, ecosystem: item.ecosystem, versions: item.versions ?? [], note: item.note }
    }
    else {
      const key = await catalogKey(item.vendor, item.product)
      if (!key) throw createError({ statusCode: 422, statusMessage: `"${item.product.slice(0, 40)}" is not a usable product name` })
      row = { teamId, userId, kind: 'product', key: `product:${key}`, vendor: item.vendor, product: item.product, ecosystem: null, versions: item.versions ?? [], note: item.note }
    }
    if (seen.has(row.key)) continue
    seen.add(row.key)
    values.push(row)
  }
  const { limits } = await teamEntitlements(teamId)
  return await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.teams.id }).from(schema.teams).where(eq(schema.teams.id, teamId)).for('update')
    const [current] = await tx.select({ n: count() }).from(schema.inventoryItems).where(eq(schema.inventoryItems.teamId, teamId))
    const inserted = await tx.insert(schema.inventoryItems).values(values).onConflictDoNothing().returning({ id: schema.inventoryItems.id })
    if ((current?.n ?? 0) + inserted.length > limits.inventoryPerTeam) throw inventoryLimitError(limits.inventoryPerTeam)
    return { added: inserted.length, skipped: items.length - inserted.length, ids: inserted.map(r => r.id) }
  })
}
