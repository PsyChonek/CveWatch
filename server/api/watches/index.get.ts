import { requireUserId } from '../../utils/auth'
import { listWatches } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await listWatches(await requireUserId(event))
})
