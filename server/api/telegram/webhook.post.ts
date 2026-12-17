import { timingSafeEqual } from 'node:crypto'
import { and, eq, gt, isNull } from 'drizzle-orm'
import { channelLimitMessage, insertChannelWithinLimit } from '../../utils/channel-write'
import { channelHint } from '../../utils/channels'
import { encryptJson } from '../../utils/crypto'
import { useDb, schema } from '../../utils/db'
import { logger } from '../../utils/logger'

interface Update {
  message?: {
    text?: string
    chat?: { id: number, type: string, title?: string }
  }
}

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a)
  const bb = Buffer.from(b)
  return ab.length === bb.length && timingSafeEqual(ab, bb)
}

async function reply(token: string, chatId: number, text: string) {
  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text }),
    signal: AbortSignal.timeout(10000),
  }).catch(() => {})
}

export default defineEventHandler(async (event) => {
  const config = useRuntimeConfig(event)
  const header = getHeader(event, 'x-telegram-bot-api-secret-token') ?? ''
  if (!config.telegramWebhookSecret || !safeEqual(header, config.telegramWebhookSecret)) {
    throw createError({ statusCode: 401, statusMessage: 'Unauthorized' })
  }
  const update = await readBody<Update>(event)
  const text = update.message?.text ?? ''
  const chat = update.message?.chat
  const match = text.match(/^\/start(?:@\w+)?\s+([\w-]{10,64})$/)
  if (!chat || !match) return { ok: true }

  const secret = { chatId: String(chat.id) }
  // The code is consumed and the channel created in one transaction, and the channel
  // limit is checked again here under a lock: the code may be hours older than the check
  // done when it was issued.
  const outcome = await useDb().transaction(async (tx) => {
    const [link] = await tx.update(schema.telegramLinks)
      .set({ usedAt: new Date() })
      .where(and(eq(schema.telegramLinks.code, match[1]!), isNull(schema.telegramLinks.usedAt), gt(schema.telegramLinks.expiresAt, new Date())))
      .returning()
    if (!link) return { status: 'expired' as const }
    const { channel, limit } = await insertChannelWithinLimit({
      teamId: link.teamId,
      userId: link.userId,
      type: 'telegram',
      name: link.name,
      secret: encryptJson(secret),
      hint: channelHint('telegram', secret),
    }, tx)
    return { status: channel ? 'linked' as const : 'limit' as const, userId: link.userId, limit }
  })

  if (outcome.status === 'expired') {
    await reply(config.telegramBotToken, chat.id, 'This link has expired. Create a new one in CVEWatch.')
  }
  else if (outcome.status === 'limit') {
    await reply(config.telegramBotToken, chat.id, `${channelLimitMessage(outcome.limit)}. Remove one in CVEWatch and create a new link.`)
  }
  else {
    logger.info('telegram channel linked', { userId: outcome.userId, chatType: chat.type })
    await reply(config.telegramBotToken, chat.id, 'Connected. CVEWatch alerts for this chat will arrive here.')
  }
  return { ok: true }
})
