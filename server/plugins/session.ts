import { eq } from 'drizzle-orm'
import { isAdmin } from '../utils/auth'
import { useDb, schema } from '../utils/db'

// Runs when the app loads the session (/api/_auth/session, once per page load): ends
// the session of a deleted or suspended user so the UI stops showing them signed in,
// and keeps the admin flag in step with NUXT_ADMIN_USERS without a new sign-in.
export default defineNitroPlugin(() => {
  sessionHooks.hook('fetch', async (session, event) => {
    const current = session.user
    if (!current?.id) return
    const [user] = await useDb()
      .select({ provider: schema.users.provider, providerId: schema.users.providerId, suspendedAt: schema.users.suspendedAt })
      .from(schema.users).where(eq(schema.users.id, current.id))
    if (!user || user.suspendedAt) {
      await clearUserSession(event)
      return
    }
    const admin = isAdmin(user.provider, user.providerId)
    if (Boolean(current.admin) !== admin) await setUserSession(event, { user: { ...current, admin } })
  })
})
