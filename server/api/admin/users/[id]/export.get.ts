import { adminTargetUser, requireAdmin } from '../../../../utils/admin'
import { exportUserData } from '../../../../utils/export'
import { logger } from '../../../../utils/logger'

// The same export the user gets from their account page, for answering an access request.
export default defineEventHandler(async (event) => {
  const adminId = await requireAdmin(event)
  const target = await adminTargetUser(getRouterParam(event, 'id'))
  logger.info('admin exported user data', { adminId, userId: target.id })
  setHeader(event, 'content-disposition', `attachment; filename="cvewatch-export-${target.id}.json"`)
  return exportUserData(target.id)
})
