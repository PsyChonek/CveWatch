import { createHash, randomBytes } from 'node:crypto'
import { tokenPrefix, tokenPrefixOf } from '../../shared/api-auth'

// SHA-256 of a 256-bit random secret: nothing to brute-force, so no slow hash is needed,
// and the lookup is a plain indexed equality on the hash.
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex')
}

// The value is shown to the user once; only the hash and a short prefix are stored.
export function generateToken(): { token: string, prefix: string, hash: string } {
  const token = `${tokenPrefix}${randomBytes(32).toString('base64url')}`
  return { token, prefix: tokenPrefixOf(token), hash: hashToken(token) }
}
