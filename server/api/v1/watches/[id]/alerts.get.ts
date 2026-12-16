import { requireApi } from '../../../../utils/api-v1'
import { watchAlerts } from '../../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'read', 'reads')
  return await watchAlerts(userId, getRouterParam(event, 'id')!)
})
