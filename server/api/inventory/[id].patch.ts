import { eq } from 'drizzle-orm'
import { inventoryPatchSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { ownedInventoryItem } from '../../utils/inventory'

// Changes the versions or the note of an item; its product or package stays.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const item = await ownedInventoryItem(teamId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, inventoryPatchSchema.parse)
  await useDb().update(schema.inventoryItems).set({
    ...(input.versions !== undefined && { versions: input.versions }),
    ...(input.note !== undefined && { note: input.note }),
    updatedAt: new Date(),
  }).where(eq(schema.inventoryItems.id, item.id))
  return { ok: true }
})
