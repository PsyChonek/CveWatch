import { watchPreviewInputSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { previewTriage, previewWatch } from '../../../utils/watch-api'

// Read access, but the heavy class: it scans up to 3,000 CVE rows. Verdicts are added
// only when the request names a profile or a triage mode.
export default defineEventHandler(async (event) => {
  await requireApi(event, 'read', 'heavy')
  const { profile, aiTriage, ...input } = await readValidatedBody(event, watchPreviewInputSchema.parse)
  return await previewWatch(input, profile || aiTriage ? { triage: previewTriage({ profile, aiTriage }) } : {})
})
