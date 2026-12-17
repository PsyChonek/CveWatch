import { requireTeam } from '../../utils/auth'
import { logger } from '../../utils/logger'
import { deleteTeam } from '../../utils/teams'

// Deletes the team with everything in it: watches, channels, alerts, tokens, invites.
// Only the owner can.
export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'team', getRouterParam(event, 'id'))
  await deleteTeam(teamId)
  logger.info('team deleted', { teamId, userId })
  setResponseStatus(event, 204)
  return null
})
