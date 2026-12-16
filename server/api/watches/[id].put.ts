import { eq } from 'drizzle-orm'
import { watchInputSchema } from '../../../shared/validation'
import { ownedWatch, requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { ownChannelIds, setWatchChannels, watchValues } from '../../utils/watch-write'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const watch = await ownedWatch(userId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, watchInputSchema.parse)
  const channelIds = await ownChannelIds(userId, input.channelIds)
  const [updated] = await useDb().update(schema.watches)
    .set({ ...watchValues(input), updatedAt: new Date() })
    .where(eq(schema.watches.id, watch.id))
    .returning()
  const routes = await setWatchChannels(watch.id, channelIds, input.routes)
  return { ...updated!, channelIds, routes }
})
