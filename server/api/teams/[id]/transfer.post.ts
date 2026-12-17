import { transferInputSchema } from '../../../../shared/validation'
import { requireTeam } from '../../../utils/auth'
import { transferOwnership } from '../../../utils/teams'

// Makes another member the owner. The caller stays in the team as an admin.
export default defineEventHandler(async (event) => {
  const { teamId, userId } = await requireTeam(event, 'team', getRouterParam(event, 'id'))
  const input = await readValidatedBody(event, transferInputSchema.parse)
  await transferOwnership(teamId, userId, input.userId)
  return { ok: true }
})
