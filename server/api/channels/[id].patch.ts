import { eq } from 'drizzle-orm'
import { channelPatchSchema } from '../../../shared/validation'
import { ownedChannel, requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const channel = await ownedChannel(userId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, channelPatchSchema.parse)
  await useDb().update(schema.channels).set({
    ...(input.name !== undefined && { name: input.name }),
    ...(input.heartbeat !== undefined && { heartbeat: input.heartbeat }),
    ...(input.enable && { disabledAt: null, consecutiveFailures: 0 }),
  }).where(eq(schema.channels.id, channel.id))
  return { ok: true }
})
