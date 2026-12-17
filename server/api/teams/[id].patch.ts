import { teamInputSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { logger } from '../../utils/logger'
import { renameTeam } from '../../utils/teams'

export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'team', getRouterParam(event, 'id'))
  const { name } = await readValidatedBody(event, teamInputSchema.parse)
  await renameTeam(teamId, name)
  logger.info('team renamed', { teamId, userId })
  return { id: teamId, name }
})
