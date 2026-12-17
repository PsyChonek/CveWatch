import { eq } from 'drizzle-orm'
import { requireTeam } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { ownedInventoryItem } from '../../utils/inventory'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const item = await ownedInventoryItem(teamId, getRouterParam(event, 'id')!)
  await useDb().delete(schema.inventoryItems).where(eq(schema.inventoryItems.id, item.id))
  setResponseStatus(event, 204)
  return null
})
