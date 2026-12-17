import { requireTeam } from '../../utils/auth'
import { logger } from '../../utils/logger'
import { revokeToken } from '../../utils/token-write'

export default defineEventHandler(async (event) => {
  const { userId, teamId } = await requireTeam(event)
  const id = getRouterParam(event, 'id')!
  await revokeToken({ userId, teamId }, id)
  logger.info('api token revoked', { userId, teamId, tokenId: id })
  setResponseStatus(event, 204)
  return null
})
