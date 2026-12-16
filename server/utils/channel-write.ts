import { count, eq } from 'drizzle-orm'
import { useDb, schema } from './db'

const maxChannelsPerUser = 20

export async function assertChannelLimit(userId: string) {
  const [row] = await useDb().select({ n: count() }).from(schema.channels).where(eq(schema.channels.userId, userId))
  if ((row?.n ?? 0) >= maxChannelsPerUser) {
    throw createError({ statusCode: 422, statusMessage: `A user can have at most ${maxChannelsPerUser} channels` })
  }
}
