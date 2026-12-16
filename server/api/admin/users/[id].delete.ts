import { eq } from 'drizzle-orm'
import { adminTargetUser, assertActionable, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'
import { logger } from '../../../utils/logger'

// Deletes an account like the user's own delete does: watches, channels, alerts,
// deliveries and usage counters cascade.
export default defineEventHandler(async (event) => {
  const adminId = await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  assertActionable(target, adminId)
  await useDb().delete(schema.users).where(eq(schema.users.id, target.id))
  logger.info('admin deleted user', { adminId, userId: target.id })
  setResponseStatus(event, 204)
  return null
})
