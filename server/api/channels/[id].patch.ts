import { channelPatchSchema } from '../../../shared/validation'
import { ownedChannel, requireTeam } from '../../utils/auth'
import { updateChannel } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  // Ownership first, so a stranger gets a 404 whatever the body says.
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, channelPatchSchema.parse)
  await updateChannel(teamId, channel.id, input)
  return { ok: true }
})
