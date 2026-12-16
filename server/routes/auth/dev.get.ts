import { z } from 'zod'
import { signIn } from '../../utils/auth'

// Local development and automated tests only: sign in as a named test user.
export default defineEventHandler(async (event) => {
  const config = useRuntimeConfig(event)
  if (!config.public.devLogin || process.env.NODE_ENV === 'production') {
    throw createError({ statusCode: 404, statusMessage: 'Not found' })
  }
  const { name } = await getValidatedQuery(event, z.object({ name: z.string().regex(/^[a-z0-9-]{1,32}$/).default('dev') }).parse)
  const user = await signIn(event, { provider: 'dev', providerId: name, name: `Dev ${name}`, avatarUrl: null })
  return sendRedirect(event, user.suspendedAt ? '/login?error=suspended' : '/app')
})
