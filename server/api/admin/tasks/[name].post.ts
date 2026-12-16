import { isAdminTask } from '../../../../shared/admin'
import { requireAdmin } from '../../../utils/admin'
import { logger } from '../../../utils/logger'

// Runs one scheduled task now and waits for it. Nitro shares a run already in
// progress instead of starting a second one, so a double click is harmless.
export default defineEventHandler(async (event) => {
  const userId = await requireAdmin(event)
  const name = getRouterParam(event, 'name') ?? ''
  if (!isAdminTask(name)) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  logger.info('admin ran task', { userId, task: name })
  const { result } = await runTask(name) as { result?: unknown }
  return { result: typeof result === 'string' ? result : 'ok' }
})
