// Parsing of personal access tokens, shared by the server and the token page.

export const tokenPrefix = 'cvw_'

// `write` always comes with `read`: a token that can change things can look at them.
export const tokenScopes = ['read', 'write'] as const
export type TokenScope = typeof tokenScopes[number]

// "cvw_" and 32 random bytes as base64url (43 characters). Anything else is not one of
// ours, so it is refused before it reaches the database.
export const tokenPattern = /^cvw_[A-Za-z0-9_-]{43}$/

// How many characters of the token the list shows, so tokens can be told apart. The
// secret part is 256 bits, so six characters of it reveal nothing useful.
export const tokenDisplayLength = tokenPrefix.length + 6

export function tokenPrefixOf(token: string): string {
  return token.slice(0, tokenDisplayLength)
}

export interface BearerHeader {
  // The request names a bearer credential at all (even a malformed one).
  present: boolean
  // The token, when it has the shape of ours.
  token: string | null
}

export function parseBearer(header: string | undefined | null): BearerHeader {
  const match = /^Bearer\s+(\S+)\s*$/i.exec(header ?? '')
  if (!match) return { present: false, token: null }
  const candidate = match[1]!
  return { present: true, token: tokenPattern.test(candidate) ? candidate : null }
}

// Bearer tokens only work on the stable API and the MCP endpoint. The UI's own /api
// routes stay session-only, so a leaked token cannot delete the account or mint tokens.
export function acceptsBearer(path: string): boolean {
  const clean = path.split('?')[0]!
  return clean === '/api/v1' || clean.startsWith('/api/v1/') || clean === '/mcp' || clean.startsWith('/mcp/')
}

export function normalizeScopes(scopes: readonly TokenScope[]): TokenScope[] {
  const set = new Set<TokenScope>(scopes)
  if (set.has('write')) set.add('read')
  return tokenScopes.filter(s => set.has(s))
}

export function hasScope(scopes: readonly string[], needed: TokenScope): boolean {
  return scopes.includes(needed)
}

export function isExpired(expiresAt: Date | string | null, now: Date = new Date()): boolean {
  return expiresAt !== null && new Date(expiresAt).getTime() <= now.getTime()
}
