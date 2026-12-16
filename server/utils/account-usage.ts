import type { Plan } from '../../shared/entitlements'
import { usageSnapshot } from './fair-use'
import { activeTokenCount } from './token-write'

// What the account page and GET /api/v1/account/usage show: the plan, its limits,
// today's counted API and MCP calls per class and how many tokens are in use.
export async function accountUsage(userId: string, plan: Plan) {
  const [snapshot, tokens] = await Promise.all([usageSnapshot(userId, plan), activeTokenCount(userId)])
  return { ...snapshot, tokens: { active: tokens, limit: snapshot.limits.activeTokens } }
}
