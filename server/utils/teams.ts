import { and, asc, count, desc, eq, gt, isNull, ne, sql } from 'drizzle-orm'
import { canAssign, canRemove, inviteDays } from '../../shared/teams'
import type { AssignableRole, TeamRole } from '../../shared/teams'
import { randomToken } from './crypto'
import { useDb, schema } from './db'
import { entitlements, teamEntitlements } from './entitlements'
import { logger } from './logger'
import { hashToken } from './tokens'

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

// Teams, members and invites. Callers have checked the caller's role with requireTeam;
// the functions here still take the team id from that context and never from the body,
// and they enforce the rules a role table cannot express (one owner, limits).

function conflict(message: string): never {
  throw createError({ statusCode: 409, statusMessage: message })
}

function limitReached(message: string): never {
  throw createError({ statusCode: 422, statusMessage: message })
}

async function insertTeam(tx: Tx, ownerId: string, name: string) {
  const [team] = await tx.insert(schema.teams).values({ name, ownerId }).returning()
  await tx.insert(schema.teamMembers).values({ teamId: team!.id, userId: ownerId, role: 'owner' })
  return team!
}

// A new team owned by the user, within the number of teams their plan lets them own.
// The user row is locked so two requests cannot both take the last place.
export async function createTeam(userId: string, name: string) {
  const { limits } = await entitlements(userId)
  return await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, userId)).for('update')
    const [owned] = await tx.select({ n: count() }).from(schema.teams).where(eq(schema.teams.ownerId, userId))
    if ((owned?.n ?? 0) >= limits.ownedTeams) limitReached(`Your plan lets you own at most ${limits.ownedTeams} team${limits.ownedTeams === 1 ? '' : 's'}`)
    const team = await insertTeam(tx, userId, name)
    logger.info('team created', { userId, teamId: team.id })
    return team
  })
}

// A first sign-in gets a team of its own, so the app works straight away. Someone who
// arrives through an invite skips it and joins that team instead.
export async function ensureFirstTeam(userId: string, name: string) {
  await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, userId)).for('update')
    const [member] = await tx.select({ teamId: schema.teamMembers.teamId }).from(schema.teamMembers).where(eq(schema.teamMembers.userId, userId)).limit(1)
    if (member) return
    await insertTeam(tx, userId, name.slice(0, 60))
  })
}

// The teams the user is in, with their role, for the switcher and the account page.
export async function listMyTeams(userId: string) {
  const { teams, teamMembers, users } = schema
  const teamId = sql.raw('"teams"."id"')
  return await useDb().select({
    id: teams.id,
    name: teams.name,
    role: teamMembers.role,
    ownerName: users.name,
    members: sql<number>`(select count(*) from ${teamMembers} m where m.team_id = ${teamId})::int`,
    createdAt: teams.createdAt,
  }).from(teamMembers)
    .innerJoin(teams, eq(teams.id, teamMembers.teamId))
    .innerJoin(users, eq(users.id, teams.ownerId))
    .where(eq(teamMembers.userId, userId))
    .orderBy(desc(sql`${teamMembers.role} = 'owner'`), asc(teamMembers.createdAt))
}

export async function teamSummary(teamId: string) {
  const [team] = await useDb().select({ id: schema.teams.id, name: schema.teams.name, ownerId: schema.teams.ownerId, createdAt: schema.teams.createdAt })
    .from(schema.teams).where(eq(schema.teams.id, teamId))
  return team!
}

export async function renameTeam(teamId: string, name: string) {
  await useDb().update(schema.teams).set({ name }).where(eq(schema.teams.id, teamId))
}

// Watches, channels, alerts, deliveries, tokens and invites of the team cascade.
export async function deleteTeam(teamId: string) {
  await useDb().delete(schema.teams).where(eq(schema.teams.id, teamId))
}

export async function listMembers(teamId: string) {
  const { teamMembers, users } = schema
  return await useDb().select({
    userId: users.id,
    name: users.name,
    avatarUrl: users.avatarUrl,
    provider: users.provider,
    role: teamMembers.role,
    joinedAt: teamMembers.createdAt,
  }).from(teamMembers)
    .innerJoin(users, eq(users.id, teamMembers.userId))
    .where(eq(teamMembers.teamId, teamId))
    .orderBy(desc(sql`${teamMembers.role} = 'owner'`), asc(teamMembers.createdAt))
}

async function memberRole(teamId: string, userId: string, db: Db | Tx = useDb()): Promise<TeamRole | null> {
  const [row] = await db.select({ role: schema.teamMembers.role }).from(schema.teamMembers)
    .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, userId)))
  return row?.role ?? null
}

// A member of another team, or no member at all, is a 404 like any foreign id.
async function targetRole(teamId: string, userId: string): Promise<TeamRole> {
  const role = await memberRole(teamId, userId)
  if (!role) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  return role
}

export async function setMemberRole(actor: { teamId: string, userId: string, role: TeamRole }, targetUserId: string, role: AssignableRole) {
  const current = await targetRole(actor.teamId, targetUserId)
  if (targetUserId === actor.userId) conflict('You cannot change your own role')
  if (!canAssign(actor.role, current, role)) throw createError({ statusCode: 403, statusMessage: 'Your role in this team does not allow this' })
  await useDb().update(schema.teamMembers).set({ role })
    .where(and(eq(schema.teamMembers.teamId, actor.teamId), eq(schema.teamMembers.userId, targetUserId)))
  logger.info('team role changed', { teamId: actor.teamId, actorId: actor.userId, userId: targetUserId, role })
}

// Removes a member. Their API tokens for this team are revoked with it, so a former member
// cannot keep calling the API (the token check also refuses anyone who is not a member).
export async function removeMember(actor: { teamId: string, userId: string, role: TeamRole }, targetUserId: string) {
  const current = await targetRole(actor.teamId, targetUserId)
  if (targetUserId === actor.userId) conflict('Use Leave team to remove yourself')
  if (!canRemove(actor.role, current)) throw createError({ statusCode: 403, statusMessage: 'Your role in this team does not allow this' })
  await dropMembership(actor.teamId, targetUserId)
  logger.info('team member removed', { teamId: actor.teamId, actorId: actor.userId, userId: targetUserId })
}

export async function leaveTeam(member: { teamId: string, userId: string, role: TeamRole }) {
  if (member.role === 'owner') conflict('The owner cannot leave. Transfer ownership first, or delete the team.')
  await dropMembership(member.teamId, member.userId)
  logger.info('team member left', { teamId: member.teamId, userId: member.userId })
}

async function dropMembership(teamId: string, userId: string, tx?: Tx) {
  const run = async (t: Tx) => {
    await t.delete(schema.teamMembers).where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, userId)))
    await t.update(schema.apiTokens).set({ revokedAt: new Date() })
      .where(and(eq(schema.apiTokens.teamId, teamId), eq(schema.apiTokens.userId, userId), isNull(schema.apiTokens.revokedAt)))
  }
  return tx ? run(tx) : useDb().transaction(run)
}

// Hands the team to another member, who must be in it already. The old owner stays as an
// admin. The new owner's plan sets the team's limits from now on, and the move counts
// against the number of teams they may own.
export async function transferOwnership(teamId: string, fromUserId: string, toUserId: string, tx?: Tx) {
  if (fromUserId === toUserId) conflict('You already own this team')
  const run = async (t: Tx) => {
    const role = await memberRole(teamId, toUserId, t)
    if (!role) throw createError({ statusCode: 404, statusMessage: 'Not found' })
    await t.update(schema.teamMembers).set({ role: 'admin' })
      .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, fromUserId)))
    await t.update(schema.teamMembers).set({ role: 'owner' })
      .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, toUserId)))
    await t.update(schema.teams).set({ ownerId: toUserId }).where(eq(schema.teams.id, teamId))
  }
  if (tx) return run(tx)
  const { limits } = await entitlements(toUserId)
  await useDb().transaction(async (t) => {
    await t.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, toUserId)).for('update')
    const [owned] = await t.select({ n: count() }).from(schema.teams).where(eq(schema.teams.ownerId, toUserId))
    if ((owned?.n ?? 0) >= limits.ownedTeams) limitReached('That member already owns as many teams as their plan allows')
    await run(t)
  })
  logger.info('team ownership transferred', { teamId, fromUserId, toUserId })
}

// The teams a user owns, split by whether anyone else is in them.
async function ownedTeams(userId: string, db: Db | Tx = useDb()) {
  const teamId = sql.raw('"teams"."id"')
  return await db.select({
    id: schema.teams.id,
    name: schema.teams.name,
    others: sql<number>`(select count(*) from ${schema.teamMembers} m where m.team_id = ${teamId} and m.user_id <> ${userId})::int`,
  }).from(schema.teams).where(eq(schema.teams.ownerId, userId))
}

// Teams that stop the user from deleting their account: they own them and other people
// are in them. The account page lists them; the owner transfers or deletes each one.
export async function teamsBlockingDeletion(userId: string) {
  return (await ownedTeams(userId)).filter(t => t.others > 0).map(t => ({ id: t.id, name: t.name }))
}

// Before a user row is deleted: teams only they are in go with them. With `handOver`
// (an admin deleting an account), a team with other members passes to its longest-standing
// admin, else its longest-standing member; without it such a team is a 409. Pass `tx` to
// release the teams in the same transaction that deletes the user.
export async function releaseOwnedTeams(userId: string, { handOver }: { handOver: boolean }, tx?: Tx): Promise<void> {
  if (!tx) return await useDb().transaction(t => releaseOwnedTeams(userId, { handOver }, t))
  for (const team of await ownedTeams(userId, tx)) {
    if (team.others === 0) {
      await tx.delete(schema.teams).where(eq(schema.teams.id, team.id))
      continue
    }
    if (!handOver) conflict('Transfer or delete the teams other people are in first')
    const [heir] = await tx.select({ userId: schema.teamMembers.userId }).from(schema.teamMembers)
      .where(and(eq(schema.teamMembers.teamId, team.id), ne(schema.teamMembers.userId, userId)))
      .orderBy(sql`${schema.teamMembers.role} = 'admin' desc`, asc(schema.teamMembers.createdAt))
      .limit(1)
    await transferOwnership(team.id, userId, heir!.userId, tx)
    logger.info('team handed over with a deleted account', { teamId: team.id, fromUserId: userId, toUserId: heir!.userId })
  }
}

// Invites

const inviteColumns = {
  id: schema.teamInvites.id,
  role: schema.teamInvites.role,
  expiresAt: schema.teamInvites.expiresAt,
  createdAt: schema.teamInvites.createdAt,
  createdByName: schema.users.name,
}

function openInvite(now: Date) {
  const i = schema.teamInvites
  return and(isNull(i.usedAt), isNull(i.revokedAt), gt(i.expiresAt, now))
}

export async function listInvites(teamId: string) {
  return await useDb().select(inviteColumns).from(schema.teamInvites)
    .leftJoin(schema.users, eq(schema.users.id, schema.teamInvites.createdBy))
    .where(and(eq(schema.teamInvites.teamId, teamId), openInvite(new Date())))
    .orderBy(asc(schema.teamInvites.createdAt))
}

// A link for one person. The secret is in this result and nowhere else; only its hash is
// stored. Open invites are capped per team (the team row is locked while counting).
export async function createInvite(actor: { teamId: string, userId: string, role: TeamRole }, role: AssignableRole) {
  if (!canAssign(actor.role, null, role)) throw createError({ statusCode: 403, statusMessage: 'Your role in this team does not allow this' })
  const { limits } = await teamEntitlements(actor.teamId)
  return await useDb().transaction(async (tx) => {
    await tx.select({ id: schema.teams.id }).from(schema.teams).where(eq(schema.teams.id, actor.teamId)).for('update')
    const [open] = await tx.select({ n: count() }).from(schema.teamInvites).where(and(eq(schema.teamInvites.teamId, actor.teamId), openInvite(new Date())))
    if ((open?.n ?? 0) >= limits.pendingInvites) limitReached(`A team can have at most ${limits.pendingInvites} open invites`)
    const secret = randomToken(32)
    const [invite] = await tx.insert(schema.teamInvites).values({
      teamId: actor.teamId,
      tokenHash: hashToken(secret),
      role,
      createdBy: actor.userId,
      expiresAt: new Date(Date.now() + inviteDays * 86400000),
    }).returning({ id: schema.teamInvites.id, role: schema.teamInvites.role, expiresAt: schema.teamInvites.expiresAt })
    logger.info('team invite created', { teamId: actor.teamId, actorId: actor.userId, inviteId: invite!.id, role })
    return { ...invite!, token: secret }
  })
}

export async function revokeInvite(teamId: string, inviteId: string) {
  const [row] = await useDb().update(schema.teamInvites).set({ revokedAt: new Date() })
    .where(and(eq(schema.teamInvites.id, inviteId), eq(schema.teamInvites.teamId, teamId), openInvite(new Date())))
    .returning({ id: schema.teamInvites.id })
  if (!row) throw createError({ statusCode: 404, statusMessage: 'Not found' })
}

// An invite secret has the shape randomToken(32) gives; anything else is not one of ours.
export function isInviteSecret(value: string): boolean {
  return /^[\w-]{43}$/.test(value)
}

async function findInvite(secret: string, db: Db | Tx = useDb()) {
  if (!isInviteSecret(secret)) return undefined
  const [row] = await db.select({
    id: schema.teamInvites.id,
    teamId: schema.teamInvites.teamId,
    role: schema.teamInvites.role,
    expiresAt: schema.teamInvites.expiresAt,
    usedAt: schema.teamInvites.usedAt,
    revokedAt: schema.teamInvites.revokedAt,
    teamName: schema.teams.name,
    invitedBy: schema.users.name,
  }).from(schema.teamInvites)
    .innerJoin(schema.teams, eq(schema.teams.id, schema.teamInvites.teamId))
    .leftJoin(schema.users, eq(schema.users.id, schema.teamInvites.createdBy))
    .where(eq(schema.teamInvites.tokenHash, hashToken(secret)))
  return row
}

// What the invite page shows before the person accepts. Used, revoked, expired and unknown
// links all look the same, so the page cannot be used to test which links ever existed.
export async function previewInvite(secret: string, userId: string) {
  const invite = await findInvite(secret)
  if (!invite || invite.usedAt || invite.revokedAt || invite.expiresAt <= new Date()) {
    throw createError({ statusCode: 410, statusMessage: 'This invite link is no longer valid' })
  }
  return {
    teamName: invite.teamName,
    role: invite.role,
    invitedBy: invite.invitedBy,
    expiresAt: invite.expiresAt,
    alreadyMember: (await memberRole(invite.teamId, userId)) !== null,
  }
}

// Joins the team with the invite's role and uses the invite up, in one transaction, so a
// link works once even when two people open it at the same time. Someone who is already in
// the team keeps their role and leaves the link unused.
export async function acceptInvite(secret: string, userId: string) {
  const outcome = await useDb().transaction(async (tx) => {
    const invite = await findInvite(secret, tx)
    if (!invite) return { status: 'gone' as const }
    if ((await memberRole(invite.teamId, userId, tx)) !== null) return { status: 'member' as const, teamId: invite.teamId }
    await tx.select({ id: schema.teams.id }).from(schema.teams).where(eq(schema.teams.id, invite.teamId)).for('update')
    const { limits } = await teamEntitlements(invite.teamId)
    const [members] = await tx.select({ n: count() }).from(schema.teamMembers).where(eq(schema.teamMembers.teamId, invite.teamId))
    if ((members?.n ?? 0) >= limits.membersPerTeam) return { status: 'full' as const }
    const [used] = await tx.update(schema.teamInvites).set({ usedAt: new Date(), usedBy: userId })
      .where(and(eq(schema.teamInvites.id, invite.id), openInvite(new Date())))
      .returning({ id: schema.teamInvites.id })
    if (!used) return { status: 'gone' as const }
    await tx.insert(schema.teamMembers).values({ teamId: invite.teamId, userId, role: invite.role })
    return { status: 'joined' as const, teamId: invite.teamId, inviteId: invite.id, role: invite.role }
  })
  if (outcome.status === 'gone') throw createError({ statusCode: 410, statusMessage: 'This invite link is no longer valid' })
  if (outcome.status === 'full') limitReached('This team is full. Ask its owner to make room.')
  if (outcome.status === 'joined') logger.info('team invite accepted', { teamId: outcome.teamId, userId, inviteId: outcome.inviteId, role: outcome.role })
  return { teamId: outcome.teamId }
}
