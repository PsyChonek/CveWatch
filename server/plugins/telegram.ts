import { errorMessage, logger } from '../utils/logger'

// Points the bot's webhook at this server on boot when Telegram is configured.
export default defineNitroPlugin(() => {
  const config = useRuntimeConfig()
  const siteUrl = config.public.siteUrl
  if (!config.telegramBotToken || !config.telegramWebhookSecret || !siteUrl.startsWith('https://')) return
  fetch(`https://api.telegram.org/bot${config.telegramBotToken}/setWebhook`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      url: `${siteUrl.replace(/\/$/, '')}/api/telegram/webhook`,
      secret_token: config.telegramWebhookSecret,
      allowed_updates: ['message'],
    }),
    signal: AbortSignal.timeout(10000),
  })
    .then(res => logger.info('telegram webhook registered', { status: res.status }))
    .catch(err => logger.warn('telegram webhook registration failed', { error: errorMessage(err) }))
})
