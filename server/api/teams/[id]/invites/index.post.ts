import { inviteInputSchema } from '../../../../../shared/validation'
import { requireTeam } from '../../../../utils/auth'
import { createInvite } from '../../../../utils/teams'

// A one-time link that lets one person join with the chosen role. The secret is in this
// response and nowhere else; the caller sends the link to the person themselves.
export default defineEventHandler(async (event) => {
  const actor = await requireTeam(event, 'members', getRouterParam(event, 'id'))
  const { role } = await readValidatedBody(event, inviteInputSchema.parse)
  const invite = await createInvite(actor, role)
  setResponseHeader(event, 'cache-control', 'no-store')
  setResponseStatus(event, 201)
  return invite
})
