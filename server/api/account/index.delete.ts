import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { logger } from '../../utils/logger'

// Deletes the account; watches, channels, alerts and deliveries cascade.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  await useDb().delete(schema.users).where(eq(schema.users.id, userId))
  await clearUserSession(event)
  logger.info('account deleted', { userId })
  setResponseStatus(event, 204)
  return null
})
