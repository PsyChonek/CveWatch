import { channelUpdateSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { ownedChannel } from '../../../utils/auth'
import { updateChannel } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireApi(event, 'write', 'writes')
  // Ownership before the body, so another team's id is a 404 whatever is sent.
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  const input = await readValidatedBody(event, channelUpdateSchema.parse)
  return await updateChannel(teamId, channel.id, input)
})
