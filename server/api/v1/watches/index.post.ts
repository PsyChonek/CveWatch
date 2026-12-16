import { watchInputSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { createWatch } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const { userId } = await requireApi(event, 'write', 'writes')
  const watch = await createWatch(userId, await readValidatedBody(event, watchInputSchema.parse))
  setResponseStatus(event, 201)
  return watch
})
