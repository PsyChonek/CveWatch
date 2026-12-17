import { teamInputSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { createTeam } from '../../utils/teams'

// A new team owned by the signed-in user, within what their plan lets them own.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const { name } = await readValidatedBody(event, teamInputSchema.parse)
  const team = await createTeam(userId, name)
  setResponseStatus(event, 201)
  return { id: team.id, name: team.name, role: 'owner' as const }
})
