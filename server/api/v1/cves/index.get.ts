import { cveSearchSchema } from '../../../../shared/validation'
import { requireApi } from '../../../utils/api-v1'
import { searchCves } from '../../../utils/cve-feed'

export default defineEventHandler(async (event) => {
  await requireApi(event, 'read', 'reads')
  return await searchCves(await getValidatedQuery(event, cveSearchSchema.parse))
})
