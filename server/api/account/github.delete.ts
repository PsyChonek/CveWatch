import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { logger } from '../../utils/logger'

// Unlinks the GitHub account. The account's own sign-in (the passphrase) keeps working;
// an account that signs in with GitHub itself has nothing to unlink. The avatar came from
// GitHub, so it goes too.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const [user] = await useDb().select({ provider: schema.users.provider })
    .from(schema.users).where(eq(schema.users.id, userId))
  if (user!.provider === 'github') {
    throw createError({ statusCode: 409, statusMessage: 'This account signs in with GitHub' })
  }
  await useDb().update(schema.users).set({ githubId: null, avatarUrl: null }).where(eq(schema.users.id, userId))
  const session = await getUserSession(event)
  if (session.user) await setUserSession(event, { user: { ...session.user, avatarUrl: null } })
  logger.info('github unlinked', { userId })
  setResponseStatus(event, 204)
  return null
})
