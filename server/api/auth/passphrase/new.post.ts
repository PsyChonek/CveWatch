import { generatePassphrase, passphraseId } from '../../../utils/passphrase'

// Step one of a passphrase sign-up: the server picks the words, so every account gets
// the full 128 bits. Nothing is stored yet; the sealed session remembers the hash
// until the user types the phrase back to /api/auth/passphrase/register.
export default defineEventHandler(async (event) => {
  const session = await getUserSession(event)
  if (session.user) throw createError({ statusCode: 409, statusMessage: 'Already signed in' })
  const phrase = generatePassphrase()
  await replaceUserSession(event, { secure: { pendingPassphrase: passphraseId(phrase) } })
  setResponseHeader(event, 'Cache-Control', 'no-store')
  return { phrase }
})
