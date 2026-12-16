import { and, eq, isNull } from 'drizzle-orm'
import { telegramLinkSchema } from '../../../shared/validation'
import { requireUserId } from '../../utils/auth'
import { assertChannelLimit } from '../../utils/channel-write'
import { randomToken } from '../../utils/crypto'
import { useDb, schema } from '../../utils/db'

// Starts the Telegram connect flow: the user opens the deep link, presses
// Start (or adds the bot to a group) and the webhook below creates the channel.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const config = useRuntimeConfig(event)
  if (!config.telegramBotToken || !config.public.telegramBotUsername) {
    throw createError({ statusCode: 503, statusMessage: 'Telegram is not configured on this server' })
  }
  const input = await readValidatedBody(event, telegramLinkSchema.parse)
  await assertChannelLimit(userId)
  const code = randomToken(16)
  const db = useDb()
  // One open code per user: a new one replaces any unused earlier code.
  await db.delete(schema.telegramLinks).where(and(eq(schema.telegramLinks.userId, userId), isNull(schema.telegramLinks.usedAt)))
  await db.insert(schema.telegramLinks).values({
    code,
    userId,
    name: input.name,
    expiresAt: new Date(Date.now() + 15 * 60000),
  })
  const param = input.group ? 'startgroup' : 'start'
  return { url: `https://t.me/${config.public.telegramBotUsername}?${param}=${code}`, expiresInMinutes: 15 }
})
