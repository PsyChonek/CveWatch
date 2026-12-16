import { eq } from 'drizzle-orm'
import { ownedWatch, requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { routesOf } from '../../utils/watch-write'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const watch = await ownedWatch(userId, getRouterParam(event, 'id')!)
  const links = await useDb().select().from(schema.watchChannels).where(eq(schema.watchChannels.watchId, watch.id))
  return { ...watch, channelIds: links.map(l => l.channelId), routes: routesOf(links) }
})
