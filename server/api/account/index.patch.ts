import { eq } from 'drizzle-orm'
import { accountInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { logger } from '../../utils/logger'

// Renames the signed-in user. From then on sign-in keeps this name instead of copying the
// provider's. Team names stay as they are.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const { name } = await readValidatedBody(event, accountInputSchema.parse)
  await useDb().update(schema.users).set({ name, nameCustom: true }).where(eq(schema.users.id, userId))
  const session = await getUserSession(event)
  if (session.user) await setUserSession(event, { user: { ...session.user, name } })
  logger.info('account renamed', { userId })
  return { name }
})
