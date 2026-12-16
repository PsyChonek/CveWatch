import { parseBearer } from '../../shared/api-auth'
import type { TokenScope } from '../../shared/api-auth'
import type { CallClass } from '../../shared/entitlements'
import { authenticate, requireScope, unauthorized } from './auth'
import type { AuthContext } from './auth'
import { consumeFairUse, deniedFrom, rateLimitHeaders } from './fair-use'

type H3Event = Parameters<typeof getHeader>[0]

// The start of every /api/v1 handler. Needs a bearer token (the cookie is not accepted
// here, so these routes have no CSRF surface), checks its scope, counts the call against
// the owner's fair-use limits and puts the RateLimit-* headers on the response. A refused
// call gets a 429 whose body says which limit it was, when it resets and, on the free
// plan, that the supporter plan raises it.
//
//   const { userId } = await requireApi(event, 'read', 'reads')
export async function requireApi(event: H3Event, scope: TokenScope, cls: CallClass): Promise<AuthContext> {
  if (!parseBearer(getHeader(event, 'authorization')).present) unauthorized(event, 'A bearer token is required')
  const auth = await authenticate(event)
  await requireScope(event, scope)
  const result = await consumeFairUse(auth, cls)
  setResponseHeaders(event, rateLimitHeaders(result))
  if (!result.allowed) {
    const denied = deniedFrom(result)
    throw createError({ statusCode: 429, statusMessage: 'Too Many Requests', message: denied.message, data: denied })
  }
  return auth
}
