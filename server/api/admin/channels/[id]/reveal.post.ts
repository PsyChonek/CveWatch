import { eq } from 'drizzle-orm'
import type { RevealedChannel } from '../../../../../shared/admin'
import { requireAdmin } from '../../../../utils/admin'
import { isUuid, notFound } from '../../../../utils/auth'
import type { ChannelSecret } from '../../../../utils/channels'
import { decryptJson } from '../../../../utils/crypto'
import { useDb, schema } from '../../../../utils/db'
import { logger } from '../../../../utils/logger'

// The full destination of one channel, for an admin who clicked Show. POST so the
// origin check applies and nothing caches it; every call is logged as an audit event.
export default defineEventHandler(async (event): Promise<RevealedChannel> => {
  const adminId = await requireAdmin(event)
  const id = getRouterParam(event, 'id')
  if (!id || !isUuid(id)) notFound()
  const [channel] = await useDb()
    .select({ secret: schema.channels.secret, userId: schema.channels.userId })
    .from(schema.channels)
    .where(eq(schema.channels.id, id))
  if (!channel) notFound()

  const secret = decryptJson<ChannelSecret>(channel.secret)
  logger.info('admin revealed channel destination', { adminId, channelId: id, ownerId: channel.userId })
  setResponseHeader(event, 'cache-control', 'no-store')
  return {
    url: secret.url ?? null,
    chatId: secret.chatId ?? null,
    signingSecret: Boolean(secret.signingSecret),
  }
})
