import { kevListSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { searchCves } from '../../../utils/cve-feed'

// The CISA Known Exploited Vulnerabilities catalog, newest addition first.
export default defineEventHandler(async (event) => {
  await requireApi(event, 'read', 'reads')
  const input = await getValidatedQuery(event, kevListSchema.parse)
  return await searchCves({ ...input, kev: '1', sort: input.sort ?? 'kev' })
})
