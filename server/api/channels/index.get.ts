import { requireTeam } from '../../utils/auth'
import { listChannels } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await listChannels((await requireTeam(event)).teamId)
})
