import { and, eq } from 'drizzle-orm'
import { passphraseSchema } from '../../../../shared/validation'
import { signIn } from '../../../utils/auth'
import { useDb, schema } from '../../../utils/db'
import { logger } from '../../../utils/logger'
import { isValidPassphrase, passphraseId, passphraseProvider } from '../../../utils/passphrase'

// Signs in to an existing passphrase account. Never creates one: that takes the
// confirmed sign-up flow.
export default defineEventHandler(async (event) => {
  const { phrase } = await readValidatedBody(event, passphraseSchema.parse)
  if (!isValidPassphrase(phrase)) throw createError({ statusCode: 400, statusMessage: 'Not a valid passphrase' })
  const id = passphraseId(phrase)
  const [account] = await useDb().select({ name: schema.users.name }).from(schema.users)
    .where(and(eq(schema.users.provider, passphraseProvider), eq(schema.users.providerId, id)))
  if (!account) {
    logger.warn('passphrase sign-in for an unknown account')
    throw createError({ statusCode: 401, statusMessage: 'Unknown passphrase' })
  }
  const user = await signIn(event, { provider: passphraseProvider, providerId: id, name: account.name, avatarUrl: null })
  if (user.suspendedAt) throw createError({ statusCode: 403, statusMessage: 'Account suspended' })
  return { ok: true }
})
