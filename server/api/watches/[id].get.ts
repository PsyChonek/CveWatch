import { requireTeam } from '../../utils/auth'
import { getWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await getWatch((await requireTeam(event)).teamId, getRouterParam(event, 'id')!)
})
