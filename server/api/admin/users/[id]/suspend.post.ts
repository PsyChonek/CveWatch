import { eq } from 'drizzle-orm'
import { z } from 'zod'
import { adminTargetUser, assertActionable, requireAdmin } from '../../../../utils/admin'
import { useDb, schema } from '../../../../utils/db'
import { logger } from '../../../../utils/logger'

const body = z.object({ suspended: z.boolean() })

// Suspends or restores an account. A suspended user cannot sign in or call the API, and
// the teams they own get no alerts and refuse their members until restored. All data is
// kept until restored or deleted.
export default defineEventHandler(async (event) => {
  const adminId = await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  assertActionable(target, adminId)
  const { suspended } = await readValidatedBody(event, body.parse)
  const [updated] = await useDb().update(schema.users)
    .set({ suspendedAt: suspended ? (target.suspendedAt ?? new Date()) : null })
    .where(eq(schema.users.id, target.id))
    .returning({ suspendedAt: schema.users.suspendedAt })
  logger.info(suspended ? 'admin suspended user' : 'admin restored user', { adminId, userId: target.id })
  return { suspendedAt: updated?.suspendedAt ?? null }
})
