import { and, eq, inArray, isNull, lt, or } from 'drizzle-orm'
import { useDb, schema } from './db'
import { staleSources } from './dispatch'
import { logger } from './logger'
import { safePostJson } from './safe-http'

async function notifyOperator(text: string) {
  const url = process.env.NUXT_ADMIN_ALERT_WEBHOOK
  if (!url) return
  // Slack reads "text", Discord reads "content".
  await safePostJson(url, { text, content: text }).catch(err => logger.warn('operator alert failed', { error: String(err) }))
}

export async function checkSourceHealth() {
  const db = useDb()
  const stale = await staleSources()
  if (!stale.length) return
  const rows = await db.select().from(schema.sources)
    .where(and(inArray(schema.sources.name, stale), isNull(schema.sources.staleAlertedAt)))
  for (const row of rows) {
    logger.error('source is stale', { source: row.name, lastSuccessAt: row.lastSuccessAt, lastError: row.lastError })
    await notifyOperator(`CVEWatch: source "${row.name}" is stale. Last success: ${row.lastSuccessAt?.toISOString() ?? 'never'}. Last error: ${row.lastError ?? 'none'}`)
    await db.update(schema.sources).set({ staleAlertedAt: new Date() }).where(eq(schema.sources.name, row.name))
  }
}

export async function pruneOldData() {
  const db = useDb()
  const now = new Date()
  const yearAgo = new Date(now.getTime() - 365 * 24 * 3600 * 1000)
  await db.delete(schema.telegramLinks).where(or(lt(schema.telegramLinks.expiresAt, now)))
  await db.delete(schema.alerts).where(lt(schema.alerts.createdAt, yearAgo))
  const monthAgo = new Date(now.getTime() - 30 * 24 * 3600 * 1000)
  const quarterAgo = new Date(now.getTime() - 90 * 24 * 3600 * 1000)
  await db.delete(schema.sourceRuns).where(lt(schema.sourceRuns.startedAt, monthAgo))
  await db.delete(schema.jobRuns).where(lt(schema.jobRuns.startedAt, monthAgo))
  await db.delete(schema.apiUsage).where(lt(schema.apiUsage.hour, quarterAgo))
  await db.delete(schema.userApiUsage).where(lt(schema.userApiUsage.day, quarterAgo.toISOString().slice(0, 10)))
  await db.delete(schema.teamApiUsage).where(lt(schema.teamApiUsage.day, quarterAgo.toISOString().slice(0, 10)))
  // An invite that expired a month ago no longer needs to show who used or revoked it.
  await db.delete(schema.teamInvites).where(lt(schema.teamInvites.expiresAt, monthAgo))
  // Tokens revoked or expired for a month are no longer worth listing in an export.
  await db.delete(schema.apiTokens).where(or(lt(schema.apiTokens.revokedAt, monthAgo), lt(schema.apiTokens.expiresAt, monthAgo)))
}
