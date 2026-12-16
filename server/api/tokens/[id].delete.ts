import { requireUserId } from '../../utils/auth'
import { logger } from '../../utils/logger'
import { revokeToken } from '../../utils/token-write'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const id = getRouterParam(event, 'id')!
  await revokeToken(userId, id)
  logger.info('api token revoked', { userId, tokenId: id })
  setResponseStatus(event, 204)
  return null
})
