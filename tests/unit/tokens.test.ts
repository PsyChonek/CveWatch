import { describe, expect, it } from 'vitest'
import { acceptsBearer, hasScope, isExpired, normalizeScopes, parseBearer, tokenDisplayLength, tokenPattern, tokenPrefixOf } from '../../shared/api-auth'
import { generateToken, hashToken } from '../../server/utils/tokens'

describe('token generation', () => {
  it('makes a cvw_ token of 32 random bytes in base64url', () => {
    const { token } = generateToken()
    expect(token).toMatch(tokenPattern)
    expect(token).toHaveLength(4 + 43)
    expect(Buffer.from(token.slice(4), 'base64url')).toHaveLength(32)
  })

  it('never makes the same token twice', () => {
    const tokens = new Set(Array.from({ length: 200 }, () => generateToken().token))
    expect(tokens.size).toBe(200)
  })

  it('stores a SHA-256 hex hash, not the token, and a short prefix', () => {
    const { token, hash, prefix } = generateToken()
    expect(hash).toMatch(/^[0-9a-f]{64}$/)
    expect(hash).toBe(hashToken(token))
    expect(hash).not.toContain(token)
    expect(prefix).toBe(token.slice(0, tokenDisplayLength))
    expect(prefix).toHaveLength(10)
    expect(token.startsWith(prefix)).toBe(true)
  })

  it('hashes to the known SHA-256 value', () => {
    expect(hashToken('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect(hashToken('abc')).not.toBe(hashToken('abd'))
  })

  it('shows the prefix of any token', () => {
    expect(tokenPrefixOf('cvw_abcdefghijklmnop')).toBe('cvw_abcdef')
  })
})

describe('bearer parsing', () => {
  const { token } = generateToken()

  it('reads a token from an Authorization header', () => {
    expect(parseBearer(`Bearer ${token}`)).toEqual({ present: true, token })
    expect(parseBearer(`bearer   ${token}  `)).toEqual({ present: true, token })
  })

  it('treats a bearer value of another shape as present but not valid', () => {
    expect(parseBearer('Bearer abc')).toEqual({ present: true, token: null })
    expect(parseBearer(`Bearer ${token}x`)).toEqual({ present: true, token: null })
    expect(parseBearer(`Bearer ${token.slice(0, -1)}`)).toEqual({ present: true, token: null })
    expect(parseBearer('Bearer cvw_' + '!'.repeat(43))).toEqual({ present: true, token: null })
  })

  it('does not see other schemes or missing headers', () => {
    expect(parseBearer(`Basic ${token}`)).toEqual({ present: false, token: null })
    expect(parseBearer(token)).toEqual({ present: false, token: null })
    expect(parseBearer('')).toEqual({ present: false, token: null })
    expect(parseBearer(undefined)).toEqual({ present: false, token: null })
    expect(parseBearer(null)).toEqual({ present: false, token: null })
  })
})

describe('where bearer tokens are honored', () => {
  it('accepts them on the stable API and the MCP endpoint only', () => {
    for (const path of ['/api/v1/cves', '/api/v1/watches/abc/alerts?x=1', '/mcp', '/mcp/', '/api/v1']) {
      expect(acceptsBearer(path), path).toBe(true)
    }
    for (const path of ['/api/watches', '/api/account', '/api/tokens', '/api/admin/users', '/api/v10/x', '/api/v1x', '/mcpx', '/app', '/']) {
      expect(acceptsBearer(path), path).toBe(false)
    }
  })
})

describe('scopes and expiry', () => {
  it('lets write bring read along, in a fixed order', () => {
    expect(normalizeScopes(['write'])).toEqual(['read', 'write'])
    expect(normalizeScopes(['write', 'read', 'write'])).toEqual(['read', 'write'])
    expect(normalizeScopes(['read'])).toEqual(['read'])
  })

  it('checks a needed scope', () => {
    expect(hasScope(['read'], 'read')).toBe(true)
    expect(hasScope(['read'], 'write')).toBe(false)
    expect(hasScope(['read', 'write'], 'write')).toBe(true)
    expect(hasScope([], 'read')).toBe(false)
  })

  it('knows when a token is expired', () => {
    const now = new Date('2026-12-16T12:00:00Z')
    expect(isExpired(null, now)).toBe(false)
    expect(isExpired(new Date('2026-12-16T12:00:01Z'), now)).toBe(false)
    expect(isExpired(new Date('2026-12-16T12:00:00Z'), now)).toBe(true)
    expect(isExpired('2026-12-15T00:00:00Z', now)).toBe(true)
  })
})
