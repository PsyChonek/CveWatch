import { requireUserId } from '../../utils/auth'
import { entitlements } from '../../utils/entitlements'
import { listMyTeams } from '../../utils/teams'

// The teams the signed-in user is in, with their role, and how many more they can own.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const [items, { limits }] = await Promise.all([listMyTeams(userId), entitlements(userId)])
  const owned = items.filter(t => t.role === 'owner').length
  return { items, owned, ownedLimit: limits.ownedTeams }
})
