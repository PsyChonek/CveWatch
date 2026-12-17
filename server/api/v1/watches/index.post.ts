import { watchInputSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { createWatch } from '../../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const actor = await requireApi(event, 'write', 'writes')
  const watch = await createWatch(actor, await readValidatedBody(event, watchInputSchema.parse))
  setResponseStatus(event, 201)
  return watch
})
