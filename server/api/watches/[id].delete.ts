import { eq } from 'drizzle-orm'
import { ownedWatch, requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const watch = await ownedWatch(userId, getRouterParam(event, 'id')!)
  await useDb().delete(schema.watches).where(eq(schema.watches.id, watch.id))
  setResponseStatus(event, 204)
  return null
})
