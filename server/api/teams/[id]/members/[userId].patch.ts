import { memberRoleSchema } from '../../../../../shared/validation'
import { requireTeam } from '../../../../utils/auth'
import { setMemberRole } from '../../../../utils/teams'

export default defineEventHandler(async (event) => {
  const actor = await requireTeam(event, 'members', getRouterParam(event, 'id'))
  const target = getRouterParam(event, 'userId')!
  const { role } = await readValidatedBody(event, memberRoleSchema.parse)
  await setMemberRole(actor, target, role)
  return { userId: target, role }
})
