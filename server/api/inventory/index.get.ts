import { requireTeam } from '../../utils/auth'
import { listInventory } from '../../utils/inventory'

// The team's inventory, with catalog counts and the watches that cover each item.
export default defineEventHandler(async (event) => {
  return await listInventory((await requireTeam(event)).teamId)
})
