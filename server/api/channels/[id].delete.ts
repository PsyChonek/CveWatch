import { eq } from 'drizzle-orm'
import { ownedChannel, requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const channel = await ownedChannel(userId, getRouterParam(event, 'id')!)
  await useDb().delete(schema.channels).where(eq(schema.channels.id, channel.id))
  setResponseStatus(event, 204)
  return null
})
