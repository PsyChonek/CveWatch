import { requireTeam } from '../../../utils/auth'
import { leaveTeam } from '../../../utils/teams'

// Leaves the team; your API tokens for it stop working. The owner cannot leave.
export default defineEventHandler(async (event) => {
  await leaveTeam(await requireTeam(event, 'read', getRouterParam(event, 'id')))
  setResponseStatus(event, 204)
  return null
})
