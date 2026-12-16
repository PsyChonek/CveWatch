import { watchInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { updateWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  return await updateWatch(userId, getRouterParam(event, 'id')!, () => readValidatedBody(event, watchInputSchema.parse))
})
