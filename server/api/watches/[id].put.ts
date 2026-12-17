import { watchInputSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { updateWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  return await updateWatch(teamId, getRouterParam(event, 'id')!, () => readValidatedBody(event, watchInputSchema.parse))
})
