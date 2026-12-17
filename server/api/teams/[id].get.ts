import { requireTeam } from '../../utils/auth'
import { teamEntitlements } from '../../utils/entitlements'
import { teamSummary } from '../../utils/teams'

// One team for its settings page: name, the caller's role, plan and team limits.
export default defineEventHandler(async (event) => {
  const { teamId, role } = await requireTeam(event, 'read', getRouterParam(event, 'id'))
  const [team, { plan, limits }] = await Promise.all([teamSummary(teamId), teamEntitlements(teamId)])
  return {
    id: team.id,
    name: team.name,
    createdAt: team.createdAt,
    role,
    plan,
    limits: { watches: limits.watchesPerTeam, channels: limits.channelsPerTeam, members: limits.membersPerTeam, invites: limits.pendingInvites },
  }
})
