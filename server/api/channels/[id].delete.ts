import { eq } from 'drizzle-orm'
import { ownedChannel, requireTeam } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  await useDb().delete(schema.channels).where(eq(schema.channels.id, channel.id))
  setResponseStatus(event, 204)
  return null
})
