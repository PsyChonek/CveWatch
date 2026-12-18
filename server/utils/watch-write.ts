import { and, count, eq, inArray } from 'drizzle-orm'
import type { ChannelRoute } from '../../shared/routes'
import { storedConditions, storedMatch } from '../../shared/routes'
import type { WatchInput } from '../../shared/validation'
import { useDb, schema } from './db'
import { teamEntitlements } from './entitlements'

export async function assertWatchLimit(teamId: string) {
  const { limits } = await teamEntitlements(teamId)
  const [row] = await useDb().select({ n: count() }).from(schema.watches).where(eq(schema.watches.teamId, teamId))
  if ((row?.n ?? 0) >= limits.watchesPerTeam) {
    throw createError({ statusCode: 422, statusMessage: `A team can have at most ${limits.watchesPerTeam} watches` })
  }
}

// Channel ids come from the client, so keep only the team's own channels.
export async function ownChannelIds(teamId: string, ids: string[]): Promise<string[]> {
  if (!ids.length) return []
  const db = useDb()
  const rows = await db.select({ id: schema.channels.id }).from(schema.channels)
    .where(and(eq(schema.channels.teamId, teamId), inArray(schema.channels.id, ids)))
  if (rows.length !== new Set(ids).size) throw createError({ statusCode: 422, statusMessage: 'Unknown channel' })
  return rows.map(r => r.id)
}

// Links the watch to its channels and returns the stored routes. A channel without an
// entry in `routes` gets every alert in the default text.
export async function setWatchChannels(watchId: string, channelIds: string[], routes: WatchInput['routes'] = []): Promise<ChannelRoute[]> {
  const db = useDb()
  await db.delete(schema.watchChannels).where(eq(schema.watchChannels.watchId, watchId))
  if (!channelIds.length) return []
  const byChannel = new Map(routes.map(r => [r.channelId, r]))
  const links = channelIds.map(channelId => ({
    watchId,
    channelId,
    conditions: byChannel.get(channelId)?.conditions ?? [],
    match: byChannel.get(channelId)?.match ?? 'all',
    template: byChannel.get(channelId)?.template ?? null,
  }))
  await db.insert(schema.watchChannels).values(links)
  return routesOf(links)
}

// Every linked channel with its route, in the shape the API sends and accepts.
export function routesOf(links: { channelId: string, conditions: unknown, match: unknown, template: string | null }[]): ChannelRoute[] {
  return links.map(l => ({ channelId: l.channelId, conditions: storedConditions(l.conditions), match: storedMatch(l.match), template: l.template }))
}

export function watchValues(input: WatchInput) {
  return {
    // Left out keeps the stored key on update and starts a new watch without one.
    ...(input.key !== undefined ? { key: input.key } : {}),
    // The same for the exposure profile and the triage mode: left out keeps them, and a
    // new watch gets the column defaults (no facts, label).
    ...(input.profile !== undefined ? { profile: input.profile } : {}),
    ...(input.aiTriage !== undefined ? { aiTriage: input.aiTriage } : {}),
    // And for the digest's weekday and time zone (a new watch: Monday, UTC).
    ...(input.digestDay !== undefined ? { digestDay: input.digestDay } : {}),
    ...(input.digestTimeZone !== undefined ? { digestTimeZone: input.digestTimeZone } : {}),
    name: input.name,
    enabled: input.enabled,
    rules: input.rules,
    filters: input.filters,
    mode: input.mode,
    digestHour: input.digestHour,
  }
}

const keyIndex = 'watches_team_key_uq'

// Drizzle wraps the driver error, so look through the cause chain for Postgres'
// unique violation on the (team, key) index.
export function isKeyConflict(err: unknown): boolean {
  let current: unknown = err
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const { code, constraint_name: constraint, cause } = current as { code?: string, constraint_name?: string, cause?: unknown }
    if (code === '23505' && constraint === keyIndex) return true
    current = cause
  }
  return false
}

// Runs a write that can set a key and turns the unique violation into a 409.
export async function withKeyConflict<T>(write: () => Promise<T>): Promise<T> {
  try {
    return await write()
  }
  catch (err) {
    if (isKeyConflict(err)) throw createError({ statusCode: 409, statusMessage: 'Another watch of this team already uses this key' })
    throw err
  }
}
