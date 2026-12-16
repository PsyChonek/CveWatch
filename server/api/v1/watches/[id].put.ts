import { watchInputSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { updateWatch } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'write', 'writes')
  return await updateWatch(userId, getRouterParam(event, 'id')!, () => readValidatedBody(event, watchInputSchema.parse))
})
