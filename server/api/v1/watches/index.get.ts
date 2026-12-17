import { requireApi } from '../../../utils/api-v1'
import { listWatches } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireApi(event, 'read', 'reads')
  return await listWatches(teamId)
})
