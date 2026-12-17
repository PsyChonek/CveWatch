import { count, eq } from 'drizzle-orm'
import { useDb, schema } from './db'
import { teamEntitlements } from './entitlements'

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

async function channelCount(db: Db | Tx, teamId: string): Promise<number> {
  const [row] = await db.select({ n: count() }).from(schema.channels).where(eq(schema.channels.teamId, teamId))
  return row?.n ?? 0
}

export function channelLimitMessage(limit: number) {
  return `A team can have at most ${limit} channels`
}

export function channelLimitError(limit: number) {
  return createError({ statusCode: 422, statusMessage: channelLimitMessage(limit) })
}

// Early, friendly check before work that only later creates a channel (Telegram codes).
// Not a guarantee on its own: insertChannelWithinLimit is the authoritative check.
export async function assertChannelLimit(teamId: string) {
  const { limits } = await teamEntitlements(teamId)
  if (await channelCount(useDb(), teamId) >= limits.channelsPerTeam) throw channelLimitError(limits.channelsPerTeam)
}

// Counts and inserts under a row lock on the team, so concurrent requests or several
// Telegram codes redeemed at once cannot push one team past the limit.
// Returns null (and the limit) when the team is already at the limit.
export async function insertChannelWithinLimit(values: typeof schema.channels.$inferInsert, tx?: Tx) {
  const { limits } = await teamEntitlements(values.teamId)
  const run = async (t: Tx) => {
    await t.select({ id: schema.teams.id }).from(schema.teams).where(eq(schema.teams.id, values.teamId)).for('update')
    if (await channelCount(t, values.teamId) >= limits.channelsPerTeam) return { channel: null, limit: limits.channelsPerTeam }
    const [channel] = await t.insert(schema.channels).values(values)
      .returning({ id: schema.channels.id, type: schema.channels.type, name: schema.channels.name, hint: schema.channels.hint })
    return { channel: channel ?? null, limit: limits.channelsPerTeam }
  }
  return tx ? run(tx) : useDb().transaction(run)
}
