import { and, eq, sql } from 'drizzle-orm'
import { parseAdminList } from '../../shared/admin'
import { useDb, schema } from './db'
import { logger } from './logger'

type H3Event = Parameters<typeof setUserSession>[0]

// Creates or updates the user and starts a session. A suspended user gets no session;
// callers check `suspendedAt` and send them to /login?error=suspended.
export async function signIn(event: H3Event, profile: { provider: string, providerId: string, name: string, avatarUrl: string | null }) {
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

// Every owned-resource handler starts here. Returns the id of a user that still
// exists and is not suspended: a deleted account's leftover cookie gets a 401, a
// suspended one a 403, and both lose the cookie.
export async function requireUserId(event: H3Event): Promise<string> {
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
  return user.id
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
  return signIn(event as H3Event, profile)
}
