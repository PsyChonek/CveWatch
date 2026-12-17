import { parseBearer } from '../../shared/api-auth'
import type { TokenScope } from '../../shared/api-auth'
import type { CallClass } from '../../shared/entitlements'
import { requireScope, unauthorized } from './auth'
import type { TeamContext } from './auth'
import { consumeFairUse, deniedFrom, rateLimitHeaders } from './fair-use'

type H3Event = Parameters<typeof getHeader>[0]

// The start of every /api/v1 handler. Needs a bearer token (the cookie is not accepted
// here, so these routes have no CSRF surface), checks its scope against the token and the
// member's current role in the token's team, counts the call against the team's fair-use
// limits and puts the RateLimit-* headers on the response. A refused
// call gets a 429 whose body says which limit it was, when it resets and, on the free
// plan, that the supporter plan raises it.
//
//   const { teamId } = await requireApi(event, 'read', 'reads')
export async function requireApi(event: H3Event, scope: TokenScope, cls: CallClass): Promise<TeamContext> {
  const auth = await authenticateApi(event, scope)
  await chargeApi(event, auth, cls)
  return auth
}

// The two halves of requireApi, for the one handler that picks its class from the body
// (the preview: a repeat from the cache is a read, a new body a heavy call). Call both,
// in this order, before doing any work.
export async function authenticateApi(event: H3Event, scope: TokenScope): Promise<TeamContext> {
  if (!parseBearer(getHeader(event, 'authorization')).present) unauthorized(event, 'A bearer token is required')
  return await requireScope(event, scope)
}

export async function chargeApi(event: H3Event, auth: TeamContext, cls: CallClass) {
  const result = await consumeFairUse(auth, cls)
  setResponseHeaders(event, rateLimitHeaders(result))
  if (!result.allowed) {
    const denied = deniedFrom(result)
    throw createError({ statusCode: 429, statusMessage: 'Too Many Requests', message: denied.message, data: denied })
  }
}
