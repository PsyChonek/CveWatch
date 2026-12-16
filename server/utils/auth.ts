import { and, eq, sql } from 'drizzle-orm'
import { parseAdminList } from '../../shared/admin'
import { acceptsBearer, hasScope, isExpired, parseBearer, tokenScopes } from '../../shared/api-auth'
import type { TokenScope } from '../../shared/api-auth'
import type { Plan } from '../../shared/entitlements'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'
import { hashToken } from './tokens'

// The session helpers take their own event type (WritableSessionEvent); the request
// handlers get the h3 event, which fits both.
type H3Event = Parameters<typeof getHeader>[0]
type SessionEvent = Parameters<typeof setUserSession>[0]

const lastUsedGranularityMs = 60000

// Creates or updates the user and starts a session. A suspended user gets no session;
// callers check `suspendedAt` and send them to /login?error=suspended.
export async function signIn(event: SessionEvent, profile: { provider: string, providerId: string, name: string, avatarUrl: string | null }) {
  const db = useDb()
  const [user] = await db.insert(schema.users)
    .values({ ...profile, lastLoginAt: new Date() })
    .onConflictDoUpdate({
      target: [schema.users.provider, schema.users.providerId],
      set: {
        name: profile.name,
        avatarUrl: profile.avatarUrl,
        // A blocked attempt is not a sign-in.
        lastLoginAt: sql`case when ${schema.users.suspendedAt} is null then now() else ${schema.users.lastLoginAt} end`,
      },
    })
    .returning()
  if (user!.suspendedAt) {
    logger.warn('suspended user tried to sign in', { userId: user!.id, provider: profile.provider })
    return user!
  }
  await setUserSession(event, {
    user: { id: user!.id, name: user!.name, avatarUrl: user!.avatarUrl, provider: user!.provider, admin: isAdmin(user!.provider, user!.providerId) },
    loggedInAt: Date.now(),
  })
  logger.info('user signed in', { userId: user!.id, provider: profile.provider })
  return user!
}

// Who a request acts for: a signed-in browser session, or a personal access token.
export interface AuthContext {
  userId: string
  kind: 'session' | 'token'
  plan: Plan
  // A session may do everything its user can; a token only what it was created for.
  scopes: TokenScope[]
  tokenId: string | null
}

const contextKey = 'cvewatchAuth'

// Set once a handler has authenticated, so the usage middleware can attribute a bearer
// request to its user when the response finishes.
export function authOf(event: H3Event): AuthContext | undefined {
  return event.context[contextKey] as AuthContext | undefined
}

// 401 that tells a client which scheme to use.
export function unauthorized(event: H3Event, message = 'Unauthorized'): never {
  setResponseHeader(event, 'www-authenticate', 'Bearer realm="cvewatch"')
  throw createError({ statusCode: 401, statusMessage: message })
}

// A deleted account's leftover cookie gets a 401, a suspended one a 403, and both lose
// the cookie.
async function authenticateSession(event: H3Event): Promise<AuthContext> {
  const session = await requireUserSession(event)
  const db = useDb()
  const [user] = await db.select({ id: schema.users.id, suspendedAt: schema.users.suspendedAt, plan: schema.users.plan })
    .from(schema.users).where(eq(schema.users.id, session.user.id))
  if (!user) {
    await clearUserSession(event)
    throw createError({ statusCode: 401, statusMessage: 'Unauthorized' })
  }
  if (user.suspendedAt) {
    await clearUserSession(event)
    throw createError({ statusCode: 403, statusMessage: 'Account suspended' })
  }
  return { userId: user.id, kind: 'session', plan: user.plan, scopes: [...tokenScopes], tokenId: null }
}

// Revoked, expired and unknown tokens all get the same answer. A suspended owner gets
// a 403 with a token too, as with a cookie. Token values are never logged.
async function authenticateToken(event: H3Event, token: string | null): Promise<AuthContext> {
  if (!token) return unauthorized(event, 'Invalid or expired token')
  const db = useDb()
  const t = schema.apiTokens
  const [row] = await db.select({
    id: t.id,
    userId: t.userId,
    scopes: t.scopes,
    expiresAt: t.expiresAt,
    revokedAt: t.revokedAt,
    lastUsedAt: t.lastUsedAt,
    suspendedAt: schema.users.suspendedAt,
    plan: schema.users.plan,
  }).from(t).innerJoin(schema.users, eq(schema.users.id, t.userId)).where(eq(t.tokenHash, hashToken(token)))
  if (!row || row.revokedAt || isExpired(row.expiresAt)) return unauthorized(event, 'Invalid or expired token')
  if (row.suspendedAt) {
    logger.warn('suspended user called the API', { userId: row.userId, tokenId: row.id })
    throw createError({ statusCode: 403, statusMessage: 'Account suspended' })
  }
  // At most one write a minute per token, however busy the client is.
  if (!row.lastUsedAt || Date.now() - row.lastUsedAt.getTime() > lastUsedGranularityMs) {
    void db.update(t).set({ lastUsedAt: new Date() }).where(eq(t.id, row.id))
      .catch(err => logger.warn('could not record token use', { tokenId: row.id, error: errorMessage(err) }))
  }
  const scopes = tokenScopes.filter(scope => row.scopes.includes(scope))
  return { userId: row.userId, kind: 'token', plan: row.plan, scopes, tokenId: row.id }
}

// Authenticates the request once. A bearer token is honored only where acceptsBearer
// says so (/api/v1 and /mcp); everywhere else the Authorization header is ignored, so a
// token cannot reach the UI's own routes (account deletion, token creation, admin).
export async function authenticate(event: H3Event): Promise<AuthContext> {
  const cached = authOf(event)
  if (cached) return cached
  const bearer = acceptsBearer(event.path) ? parseBearer(getHeader(event, 'authorization')) : null
  const auth = bearer?.present ? await authenticateToken(event, bearer.token) : await authenticateSession(event)
  event.context[contextKey] = auth
  return auth
}

// Every owned-resource handler starts here. Returns the id of a user that still
// exists and is not suspended.
export async function requireUserId(event: H3Event): Promise<string> {
  return (await authenticate(event)).userId
}

// For handlers that change data: a token needs the scope, a session always has it.
export async function requireScope(event: H3Event, scope: TokenScope): Promise<AuthContext> {
  const auth = await authenticate(event)
  if (!hasScope(auth.scopes, scope)) {
    throw createError({ statusCode: 403, statusMessage: `This token has no ${scope} access` })
  }
  return auth
}

// Admins are listed by "provider:providerId" in NUXT_ADMIN_USERS.
export function isAdmin(provider: string, providerId: string): boolean {
  return parseAdminList(process.env.NUXT_ADMIN_USERS).has(`${provider}:${providerId}`)
}

export function notFound(): never {
  throw createError({ statusCode: 404, statusMessage: 'Not found' })
}

export async function ownedWatch(userId: string, id: string) {
  if (!isUuid(id)) notFound()
  const db = useDb()
  const [watch] = await db.select().from(schema.watches).where(and(eq(schema.watches.id, id), eq(schema.watches.userId, userId)))
  return watch ?? notFound()
}

// The same ownership check by the user's own key; a key is only unique per user.
export async function ownedWatchByKey(userId: string, key: string) {
  const db = useDb()
  const [watch] = await db.select().from(schema.watches).where(and(eq(schema.watches.key, key), eq(schema.watches.userId, userId)))
  return watch ?? notFound()
}

export async function ownedChannel(userId: string, id: string) {
  if (!isUuid(id)) notFound()
  const db = useDb()
  const [channel] = await db.select().from(schema.channels).where(and(eq(schema.channels.id, id), eq(schema.channels.userId, userId)))
  return channel ?? notFound()
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
}

// nuxt-auth-utils types its OAuth callbacks with the newer RequestEvent while
// the auto-imported h3 helpers expect H3Event; both are the same object.
export function redirectTo(event: unknown, path: string) {
  return sendRedirect(event as Parameters<typeof sendRedirect>[0], path)
}

export function signInFromOAuth(event: unknown, profile: Parameters<typeof signIn>[1]) {
  return signIn(event as SessionEvent, profile)
}
