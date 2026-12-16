import { requireApi } from '../../../utils/api-v1'
import { listChannels } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'read', 'reads')
  return await listChannels(userId)
})
