#!/usr/bin/env node
// Prints the NUXT_ADMIN_USERS entry for a passphrase account, for an operator who
// signs in without GitHub or Google. Reads the phrase from stdin so it never lands
// in shell history:
//
//   node scripts/passphrase-id.mjs        then type or paste the 12 words, Enter, Ctrl+D (Ctrl+Z on Windows)
//
// Must hash exactly like server/utils/passphrase.ts; tests/unit/passphrase.test.ts checks it.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

export function passphraseAdminEntry(text) {
  const normalized = text.toLowerCase().split(/[^a-z]+/).filter(Boolean).join(' ')
  const id = createHash('sha256').update(`cvewatch-passphrase:${normalized}`).digest('hex')
  return { words: normalized ? normalized.split(' ').length : 0, entry: `passphrase:${id}` }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { words, entry } = passphraseAdminEntry(readFileSync(0, 'utf8'))
  if (words !== 12) {
    console.error(`passphrase-id: expected 12 words, got ${words}`)
    process.exit(1)
  }
  console.log(entry)
}
