import { and, count, eq, gt, isNull, or } from 'drizzle-orm'
import { normalizeScopes } from '../../shared/api-auth'
import type { TokenInput } from '../../shared/validation'
import { notFound, isUuid } from './auth'
import { useDb, schema } from './db'
import { generateToken } from './tokens'

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

// Never the hash.
const tokenColumns = {
  id: schema.apiTokens.id,
  name: schema.apiTokens.name,
  prefix: schema.apiTokens.prefix,
  scopes: schema.apiTokens.scopes,
  expiresAt: schema.apiTokens.expiresAt,
  lastUsedAt: schema.apiTokens.lastUsedAt,
  createdAt: schema.apiTokens.createdAt,
}

// A token counts against the cap until it is revoked or expires.
function active(now: Date) {
  const t = schema.apiTokens
  return and(isNull(t.revokedAt), or(isNull(t.expiresAt), gt(t.expiresAt, now)))
}

export async function activeTokenCount(userId: string, db: Db | Tx = useDb()): Promise<number> {
  const [row] = await db.select({ n: count() }).from(schema.apiTokens)
    .where(and(eq(schema.apiTokens.userId, userId), active(new Date())))
  return row?.n ?? 0
}

// Counts and inserts under a row lock on the user, so concurrent creates cannot push
// one user past the cap. Returns null at the cap. The token value is in the result
// once and nowhere else.
export async function createToken(userId: string, input: TokenInput, cap: number) {
  return await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, userId)).for('update')
    if (await activeTokenCount(userId, tx) >= cap) return null
    const { token, prefix, hash } = generateToken()
    const expiresAt = input.expiresInDays ? new Date(Date.now() + input.expiresInDays * 86400000) : null
    const [row] = await tx.insert(schema.apiTokens).values({
      userId,
      name: input.name,
      prefix,
      tokenHash: hash,
      scopes: normalizeScopes(input.scopes),
      expiresAt,
    }).returning(tokenColumns)
    return { ...row!, token }
  })
}

// Tokens that have not been revoked, expired ones included so they can be cleaned up.
export async function listTokens(userId: string) {
  return await useDb().select(tokenColumns).from(schema.apiTokens)
    .where(and(eq(schema.apiTokens.userId, userId), isNull(schema.apiTokens.revokedAt)))
    .orderBy(schema.apiTokens.createdAt)
}

export async function revokeToken(userId: string, id: string) {
  if (!isUuid(id)) notFound()
  const [row] = await useDb().update(schema.apiTokens).set({ revokedAt: new Date() })
    .where(and(eq(schema.apiTokens.id, id), eq(schema.apiTokens.userId, userId), isNull(schema.apiTokens.revokedAt)))
    .returning({ id: schema.apiTokens.id })
  if (!row) notFound()
}
