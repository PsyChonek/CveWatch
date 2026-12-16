import { requireUserId } from '../../utils/auth'
import { entitlements } from '../../utils/entitlements'
import { listTokens } from '../../utils/token-write'

// Session only (the path does not accept a bearer token): a token cannot list or mint tokens.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const [items, { limits }] = await Promise.all([listTokens(userId), entitlements(userId)])
  return { items, limit: limits.activeTokens }
})
