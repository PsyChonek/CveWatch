import { watchInputSchema } from '../../../shared/validation'
import { requireTeam } from '../../utils/auth'
import { createWatch } from '../../utils/watch-api'

export default defineEventHandler(async (event) => {
  const actor = await requireTeam(event, 'write')
  const input = await readValidatedBody(event, watchInputSchema.parse)
  const watch = await createWatch(actor, input)
  setResponseStatus(event, 201)
  return watch
})
