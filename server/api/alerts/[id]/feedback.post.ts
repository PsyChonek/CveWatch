import { alertFeedbackSchema } from '../../../../shared/validation'
import { requireTeam } from '../../../utils/auth'
import { setAlertFeedback } from '../../../utils/watch-api'

// "This verdict was right" or "this verdict was wrong" on one alert of the current team.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  return await setAlertFeedback(teamId, getRouterParam(event, 'id')!, () => readValidatedBody(event, alertFeedbackSchema.parse))
})
