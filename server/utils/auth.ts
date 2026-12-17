import { and, asc, desc, eq, sql } from 'drizzle-orm'
import { alias } from 'drizzle-orm/pg-core'
import { parseAdminList } from '../../shared/admin'
import { acceptsBearer, hasScope, isExpired, parseBearer, tokenScopes } from '../../shared/api-auth'
import type { TokenScope } from '../../shared/api-auth'
import { isPlan } from '../../shared/entitlements'
import type { Plan } from '../../shared/entitlements'
import { can, roleScopes } from '../../shared/teams'
import type { TeamAction, TeamRole } from '../../shared/teams'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'
import { ensureFirstTeam } from './teams'
import { hashToken } from './tokens'

// The session helpers take their own event type (WritableSessionEvent); the request
// handlers get the h3 event, which fits both.
type H3Event = Parameters<typeof getHeader>[0]
type SessionEvent = Parameters<typeof setUserSession>[0]

const lastUsedGranularityMs = 60000

// Set by the invite page before it sends someone to sign in: they are about to join a
// team, so the first sign-in does not make them one of their own.
export const inviteCookie = 'cvewatch-invite'

// A blocked attempt is not a sign-in.
export const lastLoginNow = sql`case when ${schema.users.suspendedAt} is null then now() else ${schema.users.lastLoginAt} end`

// Creates or updates the user and starts a session. A suspended user gets no session;
// callers check `suspendedAt` and send them to /login?error=suspended.
export async function signIn(event: SessionEvent, profile: { provider: string, providerId: string, name: string, avatarUrl: string | null }) {
  const db = useDb()
  const [user] = await db.insert(schema.users)
    .values({ ...profile, lastLoginAt: new Date() })
    .onConflictDoUpdate({
      target: [schema.users.provider, schema.users.providerId],
      set: {
        // A name the user picked stays; otherwise it follows the provider.
        name: sql`case when ${schema.users.nameCustom} then ${schema.users.name} else excluded.name end`,
        avatarUrl: profile.avatarUrl,
        lastLoginAt: lastLoginNow,
      },
    })
    .returning()
  return startSession(event, user!, profile.provider)
}

// The session for a user who has just proven who they are, by `method` (which may be a
// linked GitHub account rather than the account's own provider).
export async function startSession(event: SessionEvent, user: typeof schema.users.$inferSelect, method: string) {
  if (user.suspendedAt) {
    logger.warn('suspended user tried to sign in', { userId: user.id, provider: method })
    return user
  }
  if (!getCookie(event as H3Event, inviteCookie)) await ensureFirstTeam(user.id, user.name)
  await setUserSession(event, {
    user: { id: user.id, name: user.name, avatarUrl: user.avatarUrl, provider: user.provider, admin: isAdmin(user.provider, user.providerId) },
    loggedInAt: Date.now(),
  })
  logger.info('user signed in', { userId: user.id, provider: method })
  return user
}

// Who a request acts for: a signed-in browser session, or a personal access token.
export interface AuthContext {
  userId: string
  kind: 'session' | 'token'
  // A session may do everything its user can; a token only what it was created for.
  scopes: TokenScope[]
  tokenId: string | null
  // The team a token was created in. A session picks its team per request.
  tokenTeamId: string | null
}

// The same caller, acting in one team. `scopes` is narrowed to what the role allows, so a
// viewer's write token can only read. `plan` is the plan of the team's owner.
export interface TeamContext extends AuthContext {
  teamId: string
  role: TeamRole
  plan: Plan
}

const contextKey = 'cvewatchAuth'
const teamContextKey = 'cvewatchTeam'

// How the web app names the team a request is for: a header its fetch sends from the
// tab's own state, so two tabs on two teams cannot cross, then the cookie the team
// switcher sets (server rendering has no header), then the user's default team.
export const teamHeader = 'x-cvewatch-team'
export const teamCookie = 'cvewatch-team'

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
  const [user] = await db.select({ id: schema.users.id, suspendedAt: schema.users.suspendedAt })
    .from(schema.users).where(eq(schema.users.id, session.user.id))
  if (!user) {
    await clearUserSession(event)
    throw createError({ statusCode: 401, statusMessage: 'Unauthorized' })
  }
  if (user.suspendedAt) {
    await clearUserSession(event)
    throw createError({ statusCode: 403, statusMessage: 'Account suspended' })
  }
  return { userId: user.id, kind: 'session', scopes: [...tokenScopes], tokenId: null, tokenTeamId: null }
}

// Revoked, expired and unknown tokens all get the same answer, and so does the token of
// someone who has left the team it was made in. A suspended owner gets a 403 with a token
// too, as with a cookie. Token values are never logged.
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
    teamId: t.teamId,
    suspendedAt: schema.users.suspendedAt,
    member: schema.teamMembers.userId,
  }).from(t)
    .innerJoin(schema.users, eq(schema.users.id, t.userId))
    .leftJoin(schema.teamMembers, and(eq(schema.teamMembers.teamId, t.teamId), eq(schema.teamMembers.userId, t.userId)))
    .where(eq(t.tokenHash, hashToken(token)))
  if (!row || row.revokedAt || isExpired(row.expiresAt) || !row.member) return unauthorized(event, 'Invalid or expired token')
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
  return { userId: row.userId, kind: 'token', scopes, tokenId: row.id, tokenTeamId: row.teamId }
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

// For the handlers about the user themselves (account, their teams, accepting an invite).
// Returns the id of a user that still exists and is not suspended.
export async function requireUserId(event: H3Event): Promise<string> {
  return (await authenticate(event)).userId
}

function teamIdFrom(event: H3Event, auth: AuthContext): { id: string | null, strict: boolean } {
  if (auth.tokenTeamId) return { id: auth.tokenTeamId, strict: true }
  const header = getHeader(event, teamHeader)
  if (header) return { id: header, strict: true }
  const cookie = getCookie(event, teamCookie)
  return { id: cookie && isUuid(cookie) ? cookie : null, strict: false }
}

const ownerMember = alias(schema.users, 'team_owner')

// The caller's membership in one team, with the owner's plan and suspension. Without a
// team id it is the user's default team: one they own, else the one they joined first.
async function membership(userId: string, teamId: string | null) {
  const { teams, teamMembers } = schema
  const [row] = await useDb().select({
    teamId: teamMembers.teamId,
    role: teamMembers.role,
    plan: ownerMember.plan,
    ownerSuspendedAt: ownerMember.suspendedAt,
  }).from(teamMembers)
    .innerJoin(teams, eq(teams.id, teamMembers.teamId))
    .innerJoin(ownerMember, eq(ownerMember.id, teams.ownerId))
    .where(and(eq(teamMembers.userId, userId), teamId ? eq(teamMembers.teamId, teamId) : undefined))
    .orderBy(desc(sql`${teamMembers.role} = 'owner'`), asc(teamMembers.createdAt))
    .limit(1)
  return row
}

// Every handler for team data starts here: it authenticates, finds the team and the
// caller's role in it, and checks the role allows `action`. A team the caller is not in
// is a 404, like any resource that is not theirs. A team whose owner is suspended is a
// 403 for everyone in it. `teamId` is for routes that name the team in their path.
export async function requireTeam(event: H3Event, action: TeamAction = 'read', teamId?: string): Promise<TeamContext> {
  const cached = event.context[teamContextKey] as TeamContext | undefined
  if (cached && (teamId === undefined || cached.teamId === teamId)) return assertCan(cached, action)
  const auth = await authenticate(event)
  const wanted = teamId !== undefined ? { id: teamId, strict: true } : teamIdFrom(event, auth)
  if (wanted.id !== null && !isUuid(wanted.id)) notFound()
  const row = await membership(auth.userId, wanted.id) ?? (wanted.strict ? undefined : await membership(auth.userId, null))
  if (!row) {
    if (wanted.strict) notFound()
    throw createError({ statusCode: 403, statusMessage: 'Create or join a team first' })
  }
  if (row.ownerSuspendedAt) {
    logger.warn('member of a suspended team made a request', { userId: auth.userId, teamId: row.teamId })
    throw createError({ statusCode: 403, statusMessage: 'Team suspended' })
  }
  const allowed = new Set(roleScopes(row.role))
  const team: TeamContext = {
    ...auth,
    teamId: row.teamId,
    role: row.role,
    plan: isPlan(row.plan) ? row.plan : 'free',
    scopes: auth.scopes.filter(scope => allowed.has(scope)),
  }
  if (teamId === undefined) event.context[teamContextKey] = team
  return assertCan(team, action)
}

function assertCan(team: TeamContext, action: TeamAction): TeamContext {
  if (action === 'write' && team.kind === 'token' && !hasScope(team.scopes, 'write')) {
    throw createError({ statusCode: 403, statusMessage: can(team.role, 'write') ? 'This token has no write access' : 'Your role in this team cannot change anything' })
  }
  if (!can(team.role, action)) {
    throw createError({ statusCode: 403, statusMessage: 'Your role in this team does not allow this' })
  }
  return team
}

// For handlers that need a scope on top of the team: a token needs it and the role has
// to allow it; a session has whatever its role allows.
export async function requireScope(event: H3Event, scope: TokenScope): Promise<TeamContext> {
  const team = await requireTeam(event)
  if (!hasScope(team.scopes, scope)) {
    throw createError({
      statusCode: 403,
      statusMessage: team.kind === 'token' && can(team.role, 'write') ? `This token has no ${scope} access` : 'Your role in this team cannot change anything',
    })
  }
  return team
}

// Admins are listed by "provider:providerId" in NUXT_ADMIN_USERS.
export function isAdmin(provider: string, providerId: string): boolean {
  return parseAdminList(process.env.NUXT_ADMIN_USERS).has(`${provider}:${providerId}`)
}

export function notFound(): never {
  throw createError({ statusCode: 404, statusMessage: 'Not found' })
}

// A watch of the team, or a 404 for anything else, another team's watch included.
export async function ownedWatch(teamId: string, id: string) {
  if (!isUuid(id)) notFound()
  const db = useDb()
  const [watch] = await db.select().from(schema.watches).where(and(eq(schema.watches.id, id), eq(schema.watches.teamId, teamId)))
  return watch ?? notFound()
}

// The same ownership check by the team's own key; a key is only unique per team.
export async function ownedWatchByKey(teamId: string, key: string) {
  const db = useDb()
  const [watch] = await db.select().from(schema.watches).where(and(eq(schema.watches.key, key), eq(schema.watches.teamId, teamId)))
  return watch ?? notFound()
}

export async function ownedChannel(teamId: string, id: string) {
  if (!isUuid(id)) notFound()
  const db = useDb()
  const [channel] = await db.select().from(schema.channels).where(and(eq(schema.channels.id, id), eq(schema.channels.teamId, teamId)))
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
