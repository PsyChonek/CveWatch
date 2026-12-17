import { watchPreviewInputSchema } from '../../../../shared/validation'
import { authenticateApi, chargeApi } from '../../../utils/api-v1'
import { cachedPreview, previewCacheKey, previewTriage, teamPreview } from '../../../utils/watch-api'

// Read access, but the heavy class: it scans up to 3,000 CVE rows. The same body again
// within 15 minutes comes from the cache and counts as a read. Verdicts are added only
// when the request names a profile or a triage mode, delivery per channel only when it
// names `routes`.
export default defineEventHandler(async (event) => {
  const auth = await authenticateApi(event, 'read')
  const { profile, aiTriage, routes, ...input } = await readValidatedBody(event, watchPreviewInputSchema.parse)
  const options = { triage: profile || aiTriage ? previewTriage({ profile, aiTriage }) : undefined, routes }
  await chargeApi(event, auth, cachedPreview(previewCacheKey(auth.teamId, input, options)) ? 'reads' : 'heavy')
  return await teamPreview(auth.teamId, input, options)
})
