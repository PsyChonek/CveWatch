import { and, count, eq, inArray } from 'drizzle-orm'
import type { ChannelRoute } from '../../shared/routes'
import { storedConditions } from '../../shared/routes'
import type { WatchInput } from '../../shared/validation'
import { useDb, schema } from './db'

const maxWatchesPerUser = 50

export async function assertWatchLimit(userId: string) {
  const db = useDb()
  const [row] = await db.select({ n: count() }).from(schema.watches).where(eq(schema.watches.userId, userId))
  if ((row?.n ?? 0) >= maxWatchesPerUser) {
    throw createError({ statusCode: 422, statusMessage: `A user can have at most ${maxWatchesPerUser} watches` })
  }
}

// Channel ids come from the client, so keep only the caller's own channels.
export async function ownChannelIds(userId: string, ids: string[]): Promise<string[]> {
  if (!ids.length) return []
  const db = useDb()
  const rows = await db.select({ id: schema.channels.id }).from(schema.channels)
    .where(and(eq(schema.channels.userId, userId), inArray(schema.channels.id, ids)))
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
    template: byChannel.get(channelId)?.template ?? null,
  }))
  await db.insert(schema.watchChannels).values(links)
  return routesOf(links)
}

// Every linked channel with its route, in the shape the API sends and accepts.
export function routesOf(links: { channelId: string, conditions: unknown, template: string | null }[]): ChannelRoute[] {
  return links.map(l => ({ channelId: l.channelId, conditions: storedConditions(l.conditions), template: l.template }))
}

export function watchValues(input: WatchInput) {
  return {
    name: input.name,
    enabled: input.enabled,
    rules: input.rules,
    filters: input.filters,
    mode: input.mode,
    digestHour: input.digestHour,
  }
}
