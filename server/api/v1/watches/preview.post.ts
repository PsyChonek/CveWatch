import { previewInputSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { previewWatch } from '../../../utils/watch-api'

// Read access, but the heavy class: it scans up to 3,000 CVE rows.
export default defineEventHandler(async (event) => {
  await requireApi(event, 'read', 'heavy')
  return await previewWatch(await readValidatedBody(event, previewInputSchema.parse))
})
