import { requireTeam } from '../../../utils/auth'
import { watchAlerts } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  return await watchAlerts((await requireTeam(event)).teamId, getRouterParam(event, 'id')!)
})
