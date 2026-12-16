import { redirectTo, signInFromOAuth } from '../../utils/auth'
import { logger } from '../../utils/logger'

export default defineOAuthGitHubEventHandler({
  config: { scope: [] },
  async onSuccess(event, { user }) {
    const signedIn = await signInFromOAuth(event, {
      provider: 'github',
      providerId: String(user.id),
      name: user.name || user.login,
      avatarUrl: user.avatar_url ?? null,
    })
    return redirectTo(event, signedIn.suspendedAt ? '/login?error=suspended' : '/app')
  },
  onError(event, error) {
    logger.warn('github sign-in failed', { error: error.message })
    return redirectTo(event, '/login?error=github')
  },
})
