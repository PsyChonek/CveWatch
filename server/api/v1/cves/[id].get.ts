import { requireApi } from '../../../utils/api-v1'
import { getCveRecord } from '../../../utils/cve-feed'

export default defineEventHandler(async (event) => {
  await requireApi(event, 'read', 'reads')
  const record = await getCveRecord(getRouterParam(event, 'id')!)
  if (!record) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  return record
})
