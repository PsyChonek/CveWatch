import { createHash } from 'node:crypto'
import { generateMnemonic, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { normalizePassphrase } from '../../shared/passphrase'

export const passphraseProvider = 'passphrase'

// 128 bits of entropy plus a 4-bit checksum: 12 words.
export function generatePassphrase(): string {
  return generateMnemonic(wordlist, 128)
}

// The checksum catches most typos before the database is asked.
export function isValidPassphrase(phrase: string): boolean {
  return validateMnemonic(normalizePassphrase(phrase), wordlist)
}

// Stored as the account's provider id. A plain hash is enough here, unlike for a
// chosen password: 128 random bits cannot be guessed, so slowing guesses buys nothing.
export function passphraseId(phrase: string): string {
  return createHash('sha256').update(`cvewatch-passphrase:${normalizePassphrase(phrase)}`).digest('hex')
}
