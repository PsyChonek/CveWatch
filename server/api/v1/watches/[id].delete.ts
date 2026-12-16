import { requireApi } from '../../../utils/api-v1'
import { deleteWatch } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'write', 'writes')
  await deleteWatch(userId, getRouterParam(event, 'id')!)
  setResponseStatus(event, 204)
  return null
})
