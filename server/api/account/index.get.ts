import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

// How the signed-in user signs in, and the provider:providerId entry that makes them
// an admin on a self-hosted instance (NUXT_ADMIN_USERS). Only ever their own.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const [user] = await useDb().select({ provider: schema.users.provider, providerId: schema.users.providerId })
    .from(schema.users).where(eq(schema.users.id, userId))
  return { provider: user!.provider, adminId: `${user!.provider}:${user!.providerId}` }
})
