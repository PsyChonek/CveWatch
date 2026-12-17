import { requireTeam } from '../../utils/auth'
import { teamEntitlements } from '../../utils/entitlements'
import { listTokens } from '../../utils/token-write'

// Session only (the path does not accept a bearer token): a token cannot list or mint tokens.
// Your own tokens in the current team.
export default defineEventHandler(async (event) => {
  const { userId, teamId, role } = await requireTeam(event)
  const [items, { limits }] = await Promise.all([listTokens({ userId, teamId }), teamEntitlements(teamId)])
  return { items, limit: limits.activeTokens, readOnly: role === 'viewer' }
})
