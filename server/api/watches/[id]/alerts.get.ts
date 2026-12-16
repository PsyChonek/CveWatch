import { requireUserId } from '../../../utils/auth'
import { watchAlerts } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await watchAlerts(await requireUserId(event), getRouterParam(event, 'id')!)
})
