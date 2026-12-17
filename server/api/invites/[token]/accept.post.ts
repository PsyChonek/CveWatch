import { inviteCookie, requireUserId } from '../../../utils/auth'
import { acceptInvite } from '../../../utils/teams'

// Joins the team of the invite. The link works once.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const result = await acceptInvite(getRouterParam(event, 'token')!, userId)
  deleteCookie(event, inviteCookie, { path: '/' })
  return result
})
