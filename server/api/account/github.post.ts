import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { githubLinkCookie, githubLinkMaxAge, githubLinkPath } from '../../utils/github-account'

// Starts linking a GitHub account: marks the next GitHub callback as a link for this user,
// then the page sends the browser to /auth/github. A POST, so the origin check stops
// another site from starting it.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const config = useRuntimeConfig(event)
  if (!config.oauth.github.clientId || !config.oauth.github.clientSecret) {
    throw createError({ statusCode: 404, statusMessage: 'GitHub sign-in is not set up' })
  }
  const [user] = await useDb().select({ provider: schema.users.provider, githubId: schema.users.githubId })
    .from(schema.users).where(eq(schema.users.id, userId))
  if (user!.provider === 'github' || user!.githubId) {
    throw createError({ statusCode: 409, statusMessage: 'A GitHub account is already linked' })
  }
  setCookie(event, githubLinkCookie, userId, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: githubLinkPath,
    maxAge: githubLinkMaxAge,
  })
  return { redirect: githubLinkPath }
})
