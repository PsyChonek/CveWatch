import { describe, expect, it } from 'vitest'
import { normalizePassphrase, passphraseWordCount, passphraseWords } from '../../shared/passphrase'
import { generatePassphrase, isValidPassphrase, passphraseId } from '../../server/utils/passphrase'
import { passphraseAdminEntry } from '../../scripts/passphrase-id.mjs'

describe('passphrase', () => {
  it('generates 12 distinct valid phrases', () => {
    const a = generatePassphrase()
    const b = generatePassphrase()
    expect(passphraseWords(a)).toHaveLength(passphraseWordCount)
    expect(isValidPassphrase(a)).toBe(true)
    expect(a).not.toBe(b)
  })

  it('ignores case, numbering, commas and line breaks', () => {
    const phrase = generatePassphrase()
    const messy = passphraseWords(phrase).map((w, i) => `${i + 1}. ${w.toUpperCase()}`).join(',\n  ')
    expect(normalizePassphrase(messy)).toBe(phrase)
    expect(isValidPassphrase(messy)).toBe(true)
    expect(passphraseId(messy)).toBe(passphraseId(phrase))
  })

  it('rejects a typo, a swapped word and a short phrase', () => {
    const words = passphraseWords(generatePassphrase())
    expect(isValidPassphrase(words.slice(0, 11).join(' '))).toBe(false)
    expect(isValidPassphrase(['zzzz', ...words.slice(1)].join(' '))).toBe(false)
    // The BIP39 test vector: valid checksum, and with the last word changed it is not.
    expect(isValidPassphrase('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).toBe(true)
    expect(isValidPassphrase('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon')).toBe(false)
  })

  it('derives a stable hex id that does not contain the words', () => {
    const phrase = generatePassphrase()
    const id = passphraseId(phrase)
    expect(id).toMatch(/^[0-9a-f]{64}$/)
    expect(passphraseId(phrase)).toBe(id)
    expect(passphraseId(generatePassphrase())).not.toBe(id)
  })

  it('gives operators the same id as the server, for NUXT_ADMIN_USERS', () => {
    const phrase = generatePassphrase()
    expect(passphraseAdminEntry(`${phrase.toUpperCase()}\n`)).toEqual({ words: 12, entry: `passphrase:${passphraseId(phrase)}` })
  })
})
