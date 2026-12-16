import { and, count, eq, inArray } from 'drizzle-orm'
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

export async function setWatchChannels(watchId: string, channelIds: string[]) {
  const db = useDb()
  await db.delete(schema.watchChannels).where(eq(schema.watchChannels.watchId, watchId))
  if (channelIds.length) await db.insert(schema.watchChannels).values(channelIds.map(channelId => ({ watchId, channelId })))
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
