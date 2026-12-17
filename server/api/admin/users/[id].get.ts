import { and, desc, eq, gte, inArray, sql } from 'drizzle-orm'
import { adminTargetUser, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const apiDays = 30

// One user for the admin detail page: the teams they are in, the watches and channels
// (with delivery health) of the teams they own, and daily API use. Channel secrets never
// leave the server; the hint is enough.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  const db = useDb()
  const { teams, teamMembers, watches, channels, watchChannels, alerts, deliveries, userApiUsage } = schema
  const owned = useDb().select({ id: teams.id }).from(teams).where(eq(teams.ownerId, target.id))
  const since = new Date(Date.now() - (apiDays - 1) * 86400000)
  const sinceDay = since.toISOString().slice(0, 10)

  // Qualified on purpose: drizzle prints columns of a single-table select without the
  // table name, and inside a subquery a bare "id" binds to the subquery's own table.
  const watchId = sql.raw('"watches"."id"')
  const channelId = sql.raw('"channels"."id"')

  const teamId = sql.raw('"teams"."id"')
  const [teamRows, watchRows, channelRows, apiRows] = await Promise.all([
    db.select({
      id: teams.id,
      name: teams.name,
      role: teamMembers.role,
      members: sql<number>`(select count(*) from ${teamMembers} m where m.team_id = ${teamId})::int`,
      joinedAt: teamMembers.createdAt,
    }).from(teamMembers).innerJoin(teams, eq(teams.id, teamMembers.teamId)).where(eq(teamMembers.userId, target.id)).orderBy(teamMembers.createdAt),
    db.select({
      id: watches.id,
      name: watches.name,
      enabled: watches.enabled,
      mode: watches.mode,
      rules: sql<number>`jsonb_array_length(${watches.rules})::int`,
      channels: sql<number>`(select count(*) from ${watchChannels} wc where wc.watch_id = ${watchId})::int`,
      alerts30d: sql<number>`(select count(*) from ${alerts} a where a.watch_id = ${watchId} and a.created_at > now() - interval '30 days')::int`,
      lastAlertAt: sql<Date | null>`(select max(a.created_at) from ${alerts} a where a.watch_id = ${watchId})`,
      createdAt: watches.createdAt,
    }).from(watches).where(inArray(watches.teamId, owned)).orderBy(desc(watches.createdAt)),
    db.select({
      id: channels.id,
      type: channels.type,
      name: channels.name,
      hint: channels.hint,
      heartbeat: channels.heartbeat,
      consecutiveFailures: channels.consecutiveFailures,
      lastSuccessAt: channels.lastSuccessAt,
      lastErrorAt: channels.lastErrorAt,
      lastError: channels.lastError,
      disabledAt: channels.disabledAt,
      sent30d: sql<number>`(select count(*) from ${deliveries} d where d.channel_id = ${channelId} and d.status = 'sent' and d.created_at > now() - interval '30 days')::int`,
      failed30d: sql<number>`(select count(*) from ${deliveries} d where d.channel_id = ${channelId} and d.status = 'failed' and d.created_at > now() - interval '30 days')::int`,
      createdAt: channels.createdAt,
    }).from(channels).where(inArray(channels.teamId, owned)).orderBy(desc(channels.createdAt)),
    db.select({ day: userApiUsage.day, requests: userApiUsage.requests, errors: userApiUsage.errors })
      .from(userApiUsage).where(and(eq(userApiUsage.userId, target.id), eq(userApiUsage.metric, 'requests'), gte(userApiUsage.day, sinceDay))),
  ])

  // One entry per day, oldest first, zeros where the user made no calls.
  const api = Array.from({ length: apiDays }, (_, i) => {
    const day = new Date(since.getTime() + i * 86400000).toISOString().slice(0, 10)
    const row = apiRows.find(r => r.day === day)
    return { day, requests: row?.requests ?? 0, errors: row?.errors ?? 0 }
  })

  return {
    user: {
      id: target.id,
      name: target.name,
      provider: target.provider,
      avatarUrl: target.avatarUrl,
      createdAt: target.createdAt,
      lastLoginAt: target.lastLoginAt,
      suspendedAt: target.suspendedAt,
      plan: target.plan,
      admin: target.admin,
    },
    teams: teamRows,
    watches: watchRows,
    channels: channelRows,
    api,
  }
})
