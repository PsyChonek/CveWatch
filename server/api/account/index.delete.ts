import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { logger } from '../../utils/logger'
import { releaseOwnedTeams } from '../../utils/teams'

// Deletes the account. Teams only this user is in go with it (watches, channels, alerts
// and deliveries cascade); a team other people are in has to be handed over or deleted
// first, which is a 409. Watches and channels they made in other teams stay there.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  await releaseOwnedTeams(userId, { handOver: false })
  await useDb().delete(schema.users).where(eq(schema.users.id, userId))
  await clearUserSession(event)
  logger.info('account deleted', { userId })
  setResponseStatus(event, 204)
  return null
})
