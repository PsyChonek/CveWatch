import { alertFeedbackSchema } from '../../../../shared/validation'
import { requireUserId } from '../../../utils/auth'
import { setAlertFeedback } from '../../../utils/watch-api'

// "This verdict was right" or "this verdict was wrong" on one alert of the signed-in user.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  return await setAlertFeedback(userId, getRouterParam(event, 'id')!, () => readValidatedBody(event, alertFeedbackSchema.parse))
})
