import { requireTeam } from '../../../../utils/auth'
import { listInvites } from '../../../../utils/teams'

// Open invites (not used, revoked or expired), for the people who manage members.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'members', getRouterParam(event, 'id'))
  return await listInvites(teamId)
})
