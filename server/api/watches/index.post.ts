import { watchInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { assertWatchLimit, ownChannelIds, setWatchChannels, watchValues } from '../../utils/watch-write'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const input = await readValidatedBody(event, watchInputSchema.parse)
  await assertWatchLimit(userId)
  const channelIds = await ownChannelIds(userId, input.channelIds)
  const db = useDb()
  const [watch] = await db.insert(schema.watches).values({ userId, ...watchValues(input) }).returning()
  const routes = await setWatchChannels(watch!.id, channelIds, input.routes)
  setResponseStatus(event, 201)
  return { ...watch!, channelIds, routes }
})
