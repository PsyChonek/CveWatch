import { eq } from 'drizzle-orm'
import { planInputSchema } from '../../../../../shared/validation'
import { adminTargetUser, requireAdmin } from '../../../../utils/admin'
import { useDb, schema } from '../../../../utils/db'
import { logger } from '../../../../utils/logger'

// Moves a user to another plan by hand: there is no billing. The new limits apply to
// the user's next call, and nothing is deleted when a plan is lowered.
export default defineEventHandler(async (event) => {
  const adminId = await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  const { plan } = await readValidatedBody(event, planInputSchema.parse)
  await useDb().update(schema.users).set({ plan }).where(eq(schema.users.id, target.id))
  logger.info('admin changed a plan', { adminId, userId: target.id, plan })
  return { plan }
})
