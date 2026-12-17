import { requireTeam } from '../../../../utils/auth'
import { removeMember } from '../../../../utils/teams'

// Removes a member and revokes their API tokens for this team.
export default defineEventHandler(async (event) => {
  const actor = await requireTeam(event, 'members', getRouterParam(event, 'id'))
  await removeMember(actor, getRouterParam(event, 'userId')!)
  setResponseStatus(event, 204)
  return null
})
