import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

// How the signed-in user signs in, their name, whether a GitHub account is linked, and
// the provider:providerId entry that makes them an admin on a self-hosted instance
// (NUXT_ADMIN_USERS). Only ever their own.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const { users } = schema
  const [user] = await useDb().select({
    provider: users.provider, providerId: users.providerId, name: users.name, githubId: users.githubId,
  }).from(users).where(eq(users.id, userId))
  return {
    provider: user!.provider,
    name: user!.name,
    githubLinked: user!.provider === 'github' || user!.githubId !== null,
    adminId: `${user!.provider}:${user!.providerId}`,
  }
})
