import { channelInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { assertChannelLimit } from '../../utils/channel-write'
import { channelHint, validateChannelUrl } from '../../utils/channels'
import type { ChannelSecret } from '../../utils/channels'
import { encryptJson, randomToken } from '../../utils/crypto'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const input = await readValidatedBody(event, channelInputSchema.parse)
  await assertChannelLimit(userId)
  let url: URL
  try {
    url = validateChannelUrl(input.type, input.url)
  }
  catch (err) {
    throw createError({ statusCode: 422, statusMessage: err instanceof Error ? err.message : 'Invalid URL' })
  }
  const secret: ChannelSecret = { url: url.toString() }
  if (input.type === 'webhook') secret.signingSecret = randomToken(32)
  const [channel] = await useDb().insert(schema.channels).values({
    userId,
    type: input.type,
    name: input.name,
    heartbeat: input.heartbeat,
    secret: encryptJson(secret),
    hint: channelHint(input.type, secret),
  }).returning({ id: schema.channels.id, type: schema.channels.type, name: schema.channels.name, hint: schema.channels.hint })
  setResponseStatus(event, 201)
  // The signing secret is shown once, at creation.
  return { ...channel!, signingSecret: secret.signingSecret ?? null }
})
