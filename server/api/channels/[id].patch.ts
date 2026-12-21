import { eq } from 'drizzle-orm'
import { channelPatchSchema } from '../../../shared/validation'
import { ownedChannel, requireTeam } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, channelPatchSchema.parse)
  await useDb().update(schema.channels).set({
    ...(input.name !== undefined && { name: input.name }),
    ...(input.heartbeat !== undefined && { heartbeat: input.heartbeat }),
    ...(input.heartbeatDay !== undefined && { heartbeatDay: input.heartbeatDay }),
    ...(input.heartbeatHour !== undefined && { heartbeatHour: input.heartbeatHour }),
    ...(input.heartbeatTimeZone !== undefined && { heartbeatTimeZone: input.heartbeatTimeZone }),
    ...(input.groupAlerts !== undefined && { groupAlerts: input.groupAlerts }),
    ...(input.template !== undefined && { template: input.template }),
    ...(input.checkinTemplate !== undefined && { checkinTemplate: input.checkinTemplate }),
    ...(input.enable && { disabledAt: null, consecutiveFailures: 0 }),
  }).where(eq(schema.channels.id, channel.id))
  return { ok: true }
})
