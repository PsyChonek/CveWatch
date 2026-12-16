import { requireUserId } from '../../utils/auth'
import { exportUserData } from '../../utils/export'

// GDPR data export of the signed-in account.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  setHeader(event, 'content-disposition', 'attachment; filename="cvewatch-export.json"')
  return exportUserData(userId)
})
