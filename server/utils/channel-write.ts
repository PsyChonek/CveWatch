import { count, eq } from 'drizzle-orm'
import { useDb, schema } from './db'

export const maxChannelsPerUser = 20

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

const limitMessage = `A user can have at most ${maxChannelsPerUser} channels`

async function channelCount(db: Db | Tx, userId: string): Promise<number> {
  const [row] = await db.select({ n: count() }).from(schema.channels).where(eq(schema.channels.userId, userId))
  return row?.n ?? 0
}

export function channelLimitError() {
  return createError({ statusCode: 422, statusMessage: limitMessage })
}

// Early, friendly check before work that only later creates a channel (Telegram codes).
// Not a guarantee on its own: insertChannelWithinLimit is the authoritative check.
export async function assertChannelLimit(userId: string) {
  if (await channelCount(useDb(), userId) >= maxChannelsPerUser) throw channelLimitError()
}

// Counts and inserts under a row lock on the user, so concurrent requests or several
// Telegram codes redeemed at once cannot push one user past the limit.
// Returns null when the user is already at the limit.
export async function insertChannelWithinLimit(values: typeof schema.channels.$inferInsert, tx?: Tx) {
  const run = async (t: Tx) => {
    await t.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, values.userId)).for('update')
    if (await channelCount(t, values.userId) >= maxChannelsPerUser) return null
    const [channel] = await t.insert(schema.channels).values(values)
      .returning({ id: schema.channels.id, type: schema.channels.type, name: schema.channels.name, hint: schema.channels.hint })
    return channel ?? null
  }
  return tx ? run(tx) : useDb().transaction(run)
}
