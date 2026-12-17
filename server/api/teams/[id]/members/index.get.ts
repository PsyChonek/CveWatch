import { requireTeam } from '../../../../utils/auth'
import { listMembers } from '../../../../utils/teams'

// Everyone in the team sees who else is in it, and with which role.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'read', getRouterParam(event, 'id'))
  return await listMembers(teamId)
})
