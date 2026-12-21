import { channelInputSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { assertChannelLimit, channelLimitError, insertChannelWithinLimit } from '../../utils/channel-write'
import { channelHint, validateChannelUrl } from '../../utils/channels'
import type { ChannelSecret } from '../../utils/channels'
import { encryptJson, randomToken } from '../../utils/crypto'

export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'write')
  const input = await readValidatedBody(event, channelInputSchema.parse)
  await assertChannelLimit(teamId)
  let url: URL
  try {
    url = validateChannelUrl(input.type, input.url)
  }
  catch (err) {
    throw createError({ statusCode: 422, statusMessage: err instanceof Error ? err.message : 'Invalid URL' })
  }
  const secret: ChannelSecret = { url: url.toString() }
  if (input.type === 'webhook') secret.signingSecret = randomToken(32)
  const { channel, limit } = await insertChannelWithinLimit({
    teamId,
    userId,
    type: input.type,
    name: input.name,
    heartbeat: input.heartbeat,
    heartbeatDay: input.heartbeatDay,
    heartbeatHour: input.heartbeatHour,
    heartbeatTimeZone: input.heartbeatTimeZone,
    groupAlerts: input.groupAlerts,
    template: input.template,
    checkinTemplate: input.checkinTemplate,
    secret: encryptJson(secret),
    hint: channelHint(input.type, secret),
  })
  if (!channel) throw channelLimitError(limit)
  setResponseStatus(event, 201)
  // The signing secret is shown once, at creation.
  return { ...channel, signingSecret: secret.signingSecret ?? null }
})
