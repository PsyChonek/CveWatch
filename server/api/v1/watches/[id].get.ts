import { requireApi } from '../../../utils/api-v1'
import { getWatch } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'read', 'reads')
  return await getWatch(userId, getRouterParam(event, 'id')!)
})
