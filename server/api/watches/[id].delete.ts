import { requireUserId } from '../../utils/auth'
import { deleteWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  await deleteWatch(await requireUserId(event), getRouterParam(event, 'id')!)
  setResponseStatus(event, 204)
  return null
})
