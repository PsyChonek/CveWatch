import type { Plan } from '../../shared/entitlements'
import { usageSnapshot } from './fair-use'
import { activeTokenCount } from './token-write'

// What the team page and GET /api/v1/account/usage show: the team's plan (its owner's),
// its limits, today's counted API and MCP calls of the team per class, and how many tokens
// the caller has in the team.
export async function accountUsage(member: { teamId: string, userId: string, plan: Plan }) {
  const [snapshot, tokens] = await Promise.all([usageSnapshot(member.teamId, member.plan), activeTokenCount(member)])
  return { ...snapshot, tokens: { active: tokens, limit: snapshot.limits.activeTokens } }
}
