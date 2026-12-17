import { eq } from 'drizzle-orm'
import { isAdmin } from '../utils/auth'
import { useDb, schema } from '../utils/db'

// Runs when the app loads the session (/api/_auth/session, once per page load): ends
// the session of a deleted or suspended user so the UI stops showing them signed in,
// and keeps the admin flag in step with NUXT_ADMIN_USERS without a new sign-in. The name
// and avatar follow the account too, so a rename or a GitHub link in another tab shows.
export default defineNitroPlugin(() => {
  sessionHooks.hook('fetch', async (session, event) => {
    const current = session.user
    if (!current?.id) return
    const { users } = schema
    const [user] = await useDb()
      .select({ provider: users.provider, providerId: users.providerId, suspendedAt: users.suspendedAt, name: users.name, avatarUrl: users.avatarUrl })
      .from(users).where(eq(users.id, current.id))
    if (!user || user.suspendedAt) {
      await clearUserSession(event)
      return
    }
    const admin = isAdmin(user.provider, user.providerId)
    if (Boolean(current.admin) !== admin || current.name !== user.name || (current.avatarUrl ?? null) !== user.avatarUrl) {
      await setUserSession(event, { user: { ...current, admin, name: user.name, avatarUrl: user.avatarUrl } })
    }
  })
})
