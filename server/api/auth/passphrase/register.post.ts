import { passphraseSchema } from '../../../../shared/validation'
import { signIn } from '../../../utils/auth'
import { isValidPassphrase, passphraseId, passphraseProvider } from '../../../utils/passphrase'

// Step two of a passphrase sign-up: the account exists only once the user has typed
// back the exact phrase from step one, which proves they wrote it down.
export default defineEventHandler(async (event) => {
  const { phrase } = await readValidatedBody(event, passphraseSchema.parse)
  const session = await getUserSession(event)
  if (session.user) throw createError({ statusCode: 409, statusMessage: 'Already signed in' })
  const pending = session.secure?.pendingPassphrase
  if (!pending) throw createError({ statusCode: 410, statusMessage: 'No passphrase pending' })
  const id = passphraseId(phrase)
  if (!isValidPassphrase(phrase) || id !== pending) {
    throw createError({ statusCode: 400, statusMessage: 'Passphrase does not match' })
  }
  await replaceUserSession(event, {})
  const user = await signIn(event, { provider: passphraseProvider, providerId: id, name: `Passphrase ${id.slice(0, 6)}`, avatarUrl: null })
  if (user.suspendedAt) throw createError({ statusCode: 403, statusMessage: 'Account suspended' })
  return { ok: true }
})
