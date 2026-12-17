import { inventoryAddSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { addInventoryItems } from '../../utils/inventory'

// Adds one or more items. Items the team already has are skipped, not an error.
export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'write')
  const input = await readValidatedBody(event, inventoryAddSchema.parse)
  const result = await addInventoryItems(teamId, userId, input.items)
  setResponseStatus(event, result.added ? 201 : 200)
  return result
})
