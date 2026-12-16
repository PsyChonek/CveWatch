import { eq } from 'drizzle-orm'
import { isAdmin, notFound, requireUserId } from './auth'
import { useDb, schema } from './db'
import { logger } from './logger'

type H3Event = Parameters<typeof requireUserId>[0]

// Every /api/admin handler starts here. Checked against the database and the env
// list on each request, never against the session flag, which only drives the nav.
// Anyone else gets a 404, so the admin API does not show that it exists.
export async function requireAdmin(event: H3Event): Promise<string> {
  const userId = await requireUserId(event)
  const [user] = await useDb()
    .select({ provider: schema.users.provider, providerId: schema.users.providerId })
    .from(schema.users)
    .where(eq(schema.users.id, userId))
  if (!user || !isAdmin(user.provider, user.providerId)) {
    logger.warn('admin access denied', { userId, path: event.path })
    notFound()
  }
  return userId
}
