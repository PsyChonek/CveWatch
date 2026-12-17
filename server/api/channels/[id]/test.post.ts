import { channelTestSchema } from '../../../../shared/validation'
import { ownedChannel, requireTeam } from '../../../utils/auth'
import { sendTestMessage } from '../../../utils/channel-test'

// Sends a sample CVE to the channel. With `template` it is rendered with that (unsaved)
// text, with `watchId` with that watch's text for the channel, otherwise with the
// channel's default text or the built-in body. The body is read after the ownership
// check, so a stranger gets a 404 whatever they send.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  // The plain "send a test" button posts no body at all.
  const parsed = channelTestSchema.safeParse((await readBody(event).catch(() => null)) ?? {})
  if (!parsed.success) throw createError({ statusCode: 400, statusMessage: parsed.error.issues.map(i => i.message).join('; ').slice(0, 500) })
  const input = parsed.data
  const result = await sendTestMessage(teamId, { channelId: channel.id, ...input })
  return { ok: result.ok, error: result.error }
})
