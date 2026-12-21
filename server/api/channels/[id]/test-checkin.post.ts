import { checkinTestSchema } from '../../../../shared/validation'
import { ownedChannel, requireTeam } from '../../../utils/auth'
import { sendTestCheckin } from '../../../utils/channel-test'

// Sends the weekly check-in now: with `template` the unsaved text, else the stored one; with
// `sample` one of the made-up weeks, else the channel's real numbers. The body is read after
// the ownership check, so a stranger gets a 404 whatever they send.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  const parsed = checkinTestSchema.safeParse((await readBody(event).catch(() => null)) ?? {})
  if (!parsed.success) throw createError({ statusCode: 400, statusMessage: parsed.error.issues.map(i => i.message).join('; ').slice(0, 500) })
  const result = await sendTestCheckin(teamId, { channelId: channel.id, ...parsed.data })
  return { ok: result.ok, error: result.error }
})
