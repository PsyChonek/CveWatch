import { watchInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { createWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const input = await readValidatedBody(event, watchInputSchema.parse)
  const watch = await createWatch(userId, input)
  setResponseStatus(event, 201)
  return watch
})
