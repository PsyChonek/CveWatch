import { requireUserId } from '../../utils/auth'
import { getWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await getWatch(await requireUserId(event), getRouterParam(event, 'id')!)
})
