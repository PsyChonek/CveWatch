import { and, eq, isNull, ne, or } from 'drizzle-orm'
import { lastLoginNow, signIn, startSession } from './auth'
import { useDb, schema } from './db'
import { logger } from './logger'

type H3Event = Parameters<typeof getHeader>[0]
type SessionEvent = Parameters<typeof setUserSession>[0]

export interface GithubProfile {
  githubId: string
  name: string
  avatarUrl: string | null
}

// Set by POST /api/account/github right before the browser goes to GitHub: the callback
// that comes back links the GitHub account to the signed-in user instead of signing in.
// It holds that user's id, so a callback in another session cannot pick it up.
export const githubLinkCookie = 'cvewatch-link-github'
export const githubLinkPath = '/auth/github'
export const githubLinkMaxAge = 600

export type LinkResult = 'linked' | 'taken' | 'failed'

// GitHub sign-in. An account the GitHub id is linked to comes first, so linking never
// leaves a second, GitHub-only account next to the one the user already has.
export async function signInWithGithub(event: unknown, profile: GithubProfile) {
  const { users } = schema
  const [linked] = await useDb().update(users).set({ lastLoginAt: lastLoginNow })
    .where(eq(users.githubId, profile.githubId)).returning()
  if (linked) return startSession(event as SessionEvent, linked, 'github')
  return signIn(event as SessionEvent, { provider: 'github', providerId: profile.githubId, name: profile.name, avatarUrl: profile.avatarUrl })
}

// Links a GitHub account to the user who asked for it. Refused when that GitHub account
// already signs in to CVEWatch on its own or is linked elsewhere: merging two accounts is
// not something to do behind the user's back. A GitHub account has nothing to link.
export async function linkGithub(event: unknown, linkFor: string, profile: GithubProfile): Promise<LinkResult> {
  const session = await getUserSession(event as H3Event)
  if (!session.user || session.user.id !== linkFor) {
    logger.warn('github link callback without the session that started it')
    return 'failed'
  }
  const { users } = schema
  const db = useDb()
  const [taken] = await db.select({ id: users.id }).from(users).where(and(
    ne(users.id, linkFor),
    or(eq(users.githubId, profile.githubId), and(eq(users.provider, 'github'), eq(users.providerId, profile.githubId))),
  ))
  if (taken) {
    logger.info('github link refused, the account is in use', { userId: linkFor })
    return 'taken'
  }
  let linked
  try {
    [linked] = await db.update(users)
      .set({ githubId: profile.githubId, avatarUrl: profile.avatarUrl })
      .where(and(eq(users.id, linkFor), ne(users.provider, 'github'), isNull(users.suspendedAt)))
      .returning({ avatarUrl: users.avatarUrl })
  }
  catch (err) {
    // Someone linked or signed up with the same GitHub account in the meantime.
    if (isGithubIdConflict(err)) return 'taken'
    throw err
  }
  if (!linked) return 'failed'
  await setUserSession(event as SessionEvent, { user: { ...session.user, avatarUrl: linked.avatarUrl } })
  logger.info('github linked', { userId: linkFor })
  return 'linked'
}

function isGithubIdConflict(err: unknown): boolean {
  let current: unknown = err
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const { code, constraint_name: constraint, cause } = current as { code?: string, constraint_name?: string, cause?: unknown }
    if (code === '23505' && constraint === 'users_github_id_uq') return true
    current = cause
  }
  return false
}
