import { alertFeedbackSchema } from '../../../../../shared/validation'
import { requireApi } from '../../../../utils/api-v1'
import { setAlertFeedback } from '../../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'write', 'writes')
  return await setAlertFeedback(userId, getRouterParam(event, 'id')!, () => readValidatedBody(event, alertFeedbackSchema.parse))
})
