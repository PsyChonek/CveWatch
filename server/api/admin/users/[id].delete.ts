import { eq } from 'drizzle-orm'
import { adminTargetUser, assertActionable, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'
import { logger } from '../../../utils/logger'
import { releaseOwnedTeams } from '../../../utils/teams'

// Deletes an account. Teams only this user is in go with it; a team with other members
// passes to its longest-standing admin (else member) instead of blocking, as an admin
// removing an abusive account should not have to wait on its teams.
export default defineEventHandler(async (event) => {
  const adminId = await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  assertActionable(target, adminId)
  await releaseOwnedTeams(target.id, { handOver: true })
  await useDb().delete(schema.users).where(eq(schema.users.id, target.id))
  logger.info('admin deleted user', { adminId, userId: target.id })
  setResponseStatus(event, 204)
  return null
})
