import { requireTeam } from '../../utils/auth'
import { deleteWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  await deleteWatch((await requireTeam(event, 'write')).teamId, getRouterParam(event, 'id')!)
  setResponseStatus(event, 204)
  return null
})
