import { requireUserId } from '../../utils/auth'
import { previewInvite } from '../../utils/teams'

// What an invite link offers, for the signed-in person who opened it. A link that is used,
// revoked, expired or unknown is one identical 410.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  setResponseHeader(event, 'cache-control', 'no-store')
  return await previewInvite(getRouterParam(event, 'token')!, userId)
})
