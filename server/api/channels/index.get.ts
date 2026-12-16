import { eq } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  return await useDb().select({
    id: schema.channels.id,
    type: schema.channels.type,
    name: schema.channels.name,
    hint: schema.channels.hint,
    heartbeat: schema.channels.heartbeat,
    lastSuccessAt: schema.channels.lastSuccessAt,
    lastErrorAt: schema.channels.lastErrorAt,
    lastError: schema.channels.lastError,
    disabledAt: schema.channels.disabledAt,
    createdAt: schema.channels.createdAt,
  }).from(schema.channels).where(eq(schema.channels.userId, userId)).orderBy(schema.channels.createdAt)
})
