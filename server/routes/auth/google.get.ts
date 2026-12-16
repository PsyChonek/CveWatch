import { redirectTo, signInFromOAuth } from '../../utils/auth'
import { logger } from '../../utils/logger'

export default defineOAuthGoogleEventHandler({
  config: { scope: ['openid', 'profile'] },
  async onSuccess(event, { user }) {
    await signInFromOAuth(event, {
      provider: 'google',
      providerId: String(user.sub),
      name: user.name || 'Google user',
      avatarUrl: user.picture ?? null,
    })
    return redirectTo(event, '/app')
  },
  onError(event, error) {
    logger.warn('google sign-in failed', { error: error.message })
    return redirectTo(event, '/login?error=google')
  },
})
