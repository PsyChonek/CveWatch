import { tokenInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { entitlements } from '../../utils/entitlements'
import { logger } from '../../utils/logger'
import { createToken } from '../../utils/token-write'

// Creates a token. The value is in this response and nowhere else: only its hash is stored.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const input = await readValidatedBody(event, tokenInputSchema.parse)
  const { limits } = await entitlements(userId)
  const created = await createToken(userId, input, limits.activeTokens)
  if (!created) {
    throw createError({ statusCode: 422, statusMessage: `A user can have at most ${limits.activeTokens} active API tokens` })
  }
  logger.info('api token created', { userId, tokenId: created.id, scopes: created.scopes })
  setResponseHeader(event, 'cache-control', 'no-store')
  setResponseStatus(event, 201)
  return created
})
