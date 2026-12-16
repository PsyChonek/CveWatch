import { requireApi } from '../../../utils/api-v1'
import { accountUsage } from '../../../utils/account-usage'

// Meta call: only the per-minute bucket counts, so usage can still be read once a
// daily class is used up.
export default defineEventHandler(async (event) => {
  const { userId, plan } = await requireApi(event, 'read', 'meta')
  return await accountUsage(userId, plan)
})
