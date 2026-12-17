import { can } from '../../../shared/teams'
import { tokenInputSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { teamEntitlements } from '../../utils/entitlements'
import { logger } from '../../utils/logger'
import { createToken } from '../../utils/token-write'

// Creates a token that acts as you in the current team. The value is in this response and
// nowhere else: only its hash is stored. A viewer gets a read-only token.
export default defineEventHandler(async (event) => {
  const { userId, teamId, role } = await requireTeam(event)
  const input = await readValidatedBody(event, tokenInputSchema.parse)
  const { limits } = await teamEntitlements(teamId)
  const created = await createToken({ userId, teamId, canWrite: can(role, 'write') }, input, limits.activeTokens)
  if (!created) {
    throw createError({ statusCode: 422, statusMessage: `You can have at most ${limits.activeTokens} active API tokens in a team` })
  }
  logger.info('api token created', { userId, teamId, tokenId: created.id, scopes: created.scopes })
  setResponseHeader(event, 'cache-control', 'no-store')
  setResponseStatus(event, 201)
  return created
})
