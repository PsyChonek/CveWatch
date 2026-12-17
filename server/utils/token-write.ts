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

// A member's tokens in one team: the cap is per member and team, from the team's plan.
export interface TokenOwner { userId: string, teamId: string }

function ownedBy(owner: TokenOwner) {
  return and(eq(schema.apiTokens.userId, owner.userId), eq(schema.apiTokens.teamId, owner.teamId))
}

export async function activeTokenCount(owner: TokenOwner, db: Db | Tx = useDb()): Promise<number> {
  const [row] = await db.select({ n: count() }).from(schema.apiTokens)
    .where(and(ownedBy(owner), active(new Date())))
  return row?.n ?? 0
}

// Counts and inserts under a row lock on the user, so concurrent creates cannot push
// one member past the cap. Returns null at the cap. The token value is in the result
// once and nowhere else. A viewer's token is read-only whatever was asked for.
export async function createToken(owner: TokenOwner & { canWrite: boolean }, input: TokenInput, cap: number) {
  return await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, owner.userId)).for('update')
    if (await activeTokenCount(owner, tx) >= cap) return null
    const { token, prefix, hash } = generateToken()
    const expiresAt = input.expiresInDays ? new Date(Date.now() + input.expiresInDays * 86400000) : null
    const [row] = await tx.insert(schema.apiTokens).values({
      userId: owner.userId,
      teamId: owner.teamId,
      name: input.name,
      prefix,
      tokenHash: hash,
      scopes: normalizeScopes(owner.canWrite ? input.scopes : ['read']),
      expiresAt,
    }).returning(tokenColumns)
    return { ...row!, token }
  })
}

// Tokens that have not been revoked, expired ones included so they can be cleaned up.
export async function listTokens(owner: TokenOwner) {
  return await useDb().select(tokenColumns).from(schema.apiTokens)
    .where(and(ownedBy(owner), isNull(schema.apiTokens.revokedAt)))
    .orderBy(schema.apiTokens.createdAt)
}

// Only your own tokens: an admin of the team cannot revoke a member's token by id, they
// remove the member instead (which revokes it).
export async function revokeToken(owner: TokenOwner, id: string) {
  if (!isUuid(id)) notFound()
  const [row] = await useDb().update(schema.apiTokens).set({ revokedAt: new Date() })
    .where(and(eq(schema.apiTokens.id, id), ownedBy(owner), isNull(schema.apiTokens.revokedAt)))
    .returning({ id: schema.apiTokens.id })
  if (!row) notFound()
}
