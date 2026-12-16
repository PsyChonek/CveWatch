import * as Sentry from '@sentry/nuxt'
import { requireAdmin } from '../../utils/admin'
import { logger } from '../../utils/logger'

// Sends one test event, so an admin can confirm error reporting works end to end:
//   await $fetch('/api/admin/sentry-test', { method: 'POST' })  (browser console, signed in as admin)
export default defineEventHandler(async (event) => {
  const userId = await requireAdmin(event)
  if (!Sentry.getClient()?.getDsn()) return { sent: false, eventId: null }
  const eventId = Sentry.captureException(new Error('CVEWatch test error, sent from the admin API'))
  const sent = await Sentry.flush(5000)
  logger.info('admin sent a sentry test event', { userId, eventId })
  return { sent, eventId }
})
