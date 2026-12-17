import { isUuid, notFound, requireTeam } from '../../../../utils/auth'
import { logger } from '../../../../utils/logger'
import { revokeInvite } from '../../../../utils/teams'

export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'members', getRouterParam(event, 'id'))
  const inviteId = getRouterParam(event, 'inviteId')!
  if (!isUuid(inviteId)) notFound()
  await revokeInvite(teamId, inviteId)
  logger.info('team invite revoked', { teamId, actorId: userId, inviteId })
  setResponseStatus(event, 204)
  return null
})
