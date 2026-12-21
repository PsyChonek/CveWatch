import { eq, inArray } from 'drizzle-orm'
import { useDb, schema } from './db'

// GDPR data export for one user, used by the account page and by admins answering an
// access request: the account, the teams they are in with their role, everything in the
// teams they own (inventory included), their own API tokens and their request counts. Channel secrets stay
// out: they are credentials, not personal data, and the team already holds them. Tokens
// are listed (name, team, scopes, dates) without the secret or its hash.
export async function exportUserData(userId: string) {
  const db = useDb()
  const [user] = await db.select().from(schema.users).where(eq(schema.users.id, userId))
  const memberships = await db.select({
    teamId: schema.teams.id, team: schema.teams.name, role: schema.teamMembers.role, joinedAt: schema.teamMembers.createdAt,
  }).from(schema.teamMembers).innerJoin(schema.teams, eq(schema.teams.id, schema.teamMembers.teamId)).where(eq(schema.teamMembers.userId, userId))
  const owned = (await db.select({ id: schema.teams.id }).from(schema.teams).where(eq(schema.teams.ownerId, userId))).map(t => t.id)
  const watches = owned.length ? await db.select().from(schema.watches).where(inArray(schema.watches.teamId, owned)) : []
  const channels = owned.length
    ? await db.select({
        id: schema.channels.id, teamId: schema.channels.teamId, type: schema.channels.type, name: schema.channels.name, hint: schema.channels.hint,
        heartbeat: schema.channels.heartbeat, heartbeatDay: schema.channels.heartbeatDay, heartbeatHour: schema.channels.heartbeatHour,
        heartbeatTimeZone: schema.channels.heartbeatTimeZone, groupAlerts: schema.channels.groupAlerts, template: schema.channels.template,
        checkinTemplate: schema.channels.checkinTemplate, createdAt: schema.channels.createdAt,
      }).from(schema.channels).where(inArray(schema.channels.teamId, owned))
    : []
  const inventory = owned.length ? await db.select().from(schema.inventoryItems).where(inArray(schema.inventoryItems.teamId, owned)) : []
  const watchIds = watches.map(w => w.id)
  // Which channel each watch uses, with the route conditions and message template written for it.
  const channelLinks = watchIds.length
    ? await db.select().from(schema.watchChannels).where(inArray(schema.watchChannels.watchId, watchIds))
    : []
  const alerts = watchIds.length
    ? await db.select().from(schema.alerts).where(inArray(schema.alerts.watchId, watchIds))
    : []
  const apiTokens = await db.select({
    id: schema.apiTokens.id, teamId: schema.apiTokens.teamId, name: schema.apiTokens.name, prefix: schema.apiTokens.prefix, scopes: schema.apiTokens.scopes,
    expiresAt: schema.apiTokens.expiresAt, lastUsedAt: schema.apiTokens.lastUsedAt, createdAt: schema.apiTokens.createdAt, revokedAt: schema.apiTokens.revokedAt,
  }).from(schema.apiTokens).where(eq(schema.apiTokens.userId, userId))
  const apiUsage = await db.select({ day: schema.userApiUsage.day, metric: schema.userApiUsage.metric, requests: schema.userApiUsage.requests, errors: schema.userApiUsage.errors })
    .from(schema.userApiUsage).where(eq(schema.userApiUsage.userId, userId))
  return { exportedAt: new Date().toISOString(), user, memberships, watches, channels, channelLinks, alerts, inventory, apiTokens, apiUsage }
}
