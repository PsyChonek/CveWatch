import { redirectTo } from '../../utils/auth'
import { githubLinkCookie, githubLinkPath, linkGithub, signInWithGithub } from '../../utils/github-account'
import type { GithubProfile } from '../../utils/github-account'
import { logger } from '../../utils/logger'

type H3Event = Parameters<typeof getCookie>[0]

// A link started from the account page, or else nothing. The cookie is used once.
function takeLinkRequest(event: unknown): string | undefined {
  const value = getCookie(event as H3Event, githubLinkCookie)
  if (value) deleteCookie(event as H3Event, githubLinkCookie, { path: githubLinkPath })
  return value
}

export default defineOAuthGitHubEventHandler({
  config: { scope: [] },
  async onSuccess(event, { user }) {
    const profile: GithubProfile = { githubId: String(user.id), name: user.name || user.login, avatarUrl: user.avatar_url ?? null }
    const linkFor = takeLinkRequest(event)
    if (linkFor) return redirectTo(event, `/app/account?github=${await linkGithub(event, linkFor, profile)}`)
    const signedIn = await signInWithGithub(event, profile)
    return redirectTo(event, signedIn.suspendedAt ? '/login?error=suspended' : '/app')
  },
  onError(event, error) {
    logger.warn('github sign-in failed', { error: error.message })
    if (takeLinkRequest(event)) return redirectTo(event, '/app/account?github=failed')
    return redirectTo(event, '/login?error=github')
  },
})
