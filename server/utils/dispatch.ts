import { and, eq, gte, inArray, isNotNull, isNull, lt, lte, notInArray, or, sql } from 'drizzle-orm'
import type { ChannelType } from '../../shared/types'
import type { AlertItem, ChannelSecret } from './channels'
import { sendToChannel } from './channels'
import { decryptJson } from './crypto'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'
import { matchCve, matchRelease } from './matcher'
import type { CveRow } from './store'
import { sourceStaleAfterMinutes, toMatchable } from './store'

// A CVE published longer ago than this does not alert as "new" when it is
// merely updated; it can still alert when CISA adds it to KEV.
const newCveWindowDays = 30
const retryDelaysMinutes = [1, 5, 30, 120, 360]
const disableAfterFailures = 20

type WatchRow = typeof schema.watches.$inferSelect
type ChannelRow = typeof schema.channels.$inferSelect

// Suspended accounts get no new alerts, digests or heartbeats.
function notSuspended(userId: typeof schema.watches.userId | typeof schema.channels.userId) {
  const db = useDb()
  return notInArray(userId, db.select({ id: schema.users.id }).from(schema.users).where(isNotNull(schema.users.suspendedAt)))
}

function siteUrl(): string {
  return (process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000').replace(/\/$/, '')
}

async function enabledWatchesWithChannels() {
  const db = useDb()
  const watches = await db.select().from(schema.watches).where(and(eq(schema.watches.enabled, true), notSuspended(schema.watches.userId)))
  if (!watches.length) return []
  const links = await db
    .select({ watchId: schema.watchChannels.watchId, channelId: schema.watchChannels.channelId })
    .from(schema.watchChannels)
    .innerJoin(schema.channels, eq(schema.channels.id, schema.watchChannels.channelId))
    .where(and(inArray(schema.watchChannels.watchId, watches.map(w => w.id)), isNull(schema.channels.disabledAt)))
  return watches.map(w => ({ watch: w, channelIds: links.filter(l => l.watchId === w.id).map(l => l.channelId) }))
}

async function createAlert(watch: WatchRow, channelIds: string[], values: {
  kind: 'cve' | 'kev' | 'release'
  subjectKey: string
  cveId?: string
  releaseId?: string
  matchedBy: string
}): Promise<boolean> {
  const db = useDb()
  const digest = watch.mode === 'daily'
  const [alert] = await db.insert(schema.alerts)
    .values({ watchId: watch.id, digest, ...values })
    .onConflictDoNothing()
    .returning({ id: schema.alerts.id })
  if (!alert) return false
  if (!digest && channelIds.length) {
    await db.insert(schema.deliveries)
      .values(channelIds.map(channelId => ({ alertId: alert.id, channelId })))
      .onConflictDoNothing()
  }
  return true
}

export async function dispatchCveAlerts(cveIds: string[], kind: 'cve' | 'kev') {
  if (!cveIds.length) return 0
  const db = useDb()
  const watches = await enabledWatchesWithChannels()
  if (!watches.length) return 0
  const newCutoff = Date.now() - newCveWindowDays * 24 * 3600 * 1000
  let created = 0
  for (let i = 0; i < cveIds.length; i += 500) {
    const rows = await db.select().from(schema.cves).where(inArray(schema.cves.id, cveIds.slice(i, i + 500)))
    for (const row of rows) {
      if (row.state !== 'PUBLISHED') continue
      if (kind === 'cve' && row.publishedAt && row.publishedAt.getTime() < newCutoff) continue
      const cve = toMatchable(row)
      for (const { watch, channelIds } of watches) {
        if (kind === 'kev' && !watch.filters.notifyKev) continue
        const result = matchCve(watch.rules, watch.filters, cve)
        if (!result.matched) continue
        if (await createAlert(watch, channelIds, { kind, subjectKey: row.id, cveId: row.id, matchedBy: result.by })) created++
      }
    }
  }
  if (created) {
    logger.info('alerts created', { kind, created })
    await processDeliveries()
  }
  return created
}

export async function dispatchReleaseAlerts(releaseIds: string[]) {
  if (!releaseIds.length) return 0
  const db = useDb()
  const watches = await enabledWatchesWithChannels()
  const rows = await db.select().from(schema.releases).where(inArray(schema.releases.id, releaseIds))
  let created = 0
  for (const row of rows) {
    for (const { watch, channelIds } of watches) {
      const result = matchRelease(watch.rules, watch.filters, row)
      if (!result.matched) continue
      if (await createAlert(watch, channelIds, { kind: 'release', subjectKey: `${row.repo}@${row.tag}`, releaseId: row.id, matchedBy: result.by })) created++
    }
  }
  if (created) await processDeliveries()
  return created
}

function productsOf(row: CveRow): string[] {
  const names = row.affected
    .map(a => [a.vendor, a.product].filter(v => v && v.toLowerCase() !== 'n/a').join(' '))
    .filter(Boolean)
  for (const p of [...row.packages, ...row.ghsaPackages]) names.push(`${p.ecosystem}:${p.name}${p.patched ? ` (fixed ${p.patched})` : ''}`)
  return [...new Set(names)]
}

export function cveAlertItem(row: CveRow, kind: 'cve' | 'kev', watchName: string, matchedBy: string): AlertItem {
  return {
    kind,
    id: row.id,
    title: row.title ?? '',
    url: `${siteUrl()}/cve/${row.id}`,
    summary: row.description,
    severity: row.cvssSeverity,
    score: row.cvssScore,
    epss: row.epss,
    kevAddedAt: row.kevAddedAt,
    kevDueDate: row.kevDueDate,
    ransomware: row.kevRansomware,
    products: productsOf(row),
    cveIds: [],
    watchName,
    matchedBy,
    publishedAt: row.publishedAt?.toISOString() ?? null,
  }
}

function releaseAlertItem(row: typeof schema.releases.$inferSelect, watchName: string, matchedBy: string): AlertItem {
  return {
    kind: 'release',
    id: `${row.repo} ${row.tag}`,
    title: row.title,
    url: row.url,
    summary: row.summary,
    severity: null,
    score: null,
    epss: null,
    kevAddedAt: null,
    kevDueDate: null,
    ransomware: null,
    products: [],
    cveIds: row.cveIds,
    watchName,
    matchedBy,
    publishedAt: row.publishedAt.toISOString(),
  }
}

async function loadAlertItems(alertIds: string[]): Promise<Map<string, AlertItem>> {
  const db = useDb()
  const out = new Map<string, AlertItem>()
  if (!alertIds.length) return out
  const rows = await db
    .select({ alert: schema.alerts, watchName: schema.watches.name, cve: schema.cves, release: schema.releases })
    .from(schema.alerts)
    .innerJoin(schema.watches, eq(schema.watches.id, schema.alerts.watchId))
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .leftJoin(schema.releases, eq(schema.releases.id, schema.alerts.releaseId))
    .where(inArray(schema.alerts.id, alertIds))
  for (const r of rows) {
    if (r.cve && r.alert.kind !== 'release') out.set(r.alert.id, cveAlertItem(r.cve, r.alert.kind, r.watchName, r.alert.matchedBy))
    else if (r.release) out.set(r.alert.id, releaseAlertItem(r.release, r.watchName, r.alert.matchedBy))
  }
  return out
}

export async function sendToChannelRow(channel: ChannelRow, items: AlertItem[], intro?: string) {
  const db = useDb()
  const secret = decryptJson<ChannelSecret>(channel.secret)
  const result = await sendToChannel(channel.type as ChannelType, secret, items, {
    intro,
    telegramToken: process.env.NUXT_TELEGRAM_BOT_TOKEN,
  })
  if (result.ok) {
    await db.update(schema.channels).set({ consecutiveFailures: 0, lastSuccessAt: new Date() }).where(eq(schema.channels.id, channel.id))
  }
  else {
    const failures = channel.consecutiveFailures + 1
    await db.update(schema.channels).set({
      consecutiveFailures: failures,
      lastErrorAt: new Date(),
      lastError: (result.error ?? 'unknown error').slice(0, 500),
      disabledAt: result.permanent || failures >= disableAfterFailures ? new Date() : null,
    }).where(eq(schema.channels.id, channel.id))
    logger.warn('channel send failed', { channel: channel.id, type: channel.type, permanent: result.permanent, error: result.error })
  }
  return result
}

// Sends due deliveries, grouped per channel so a burst becomes one message.
export async function processDeliveries() {
  const db = useDb()
  const due = await db
    .select({ delivery: schema.deliveries, channel: schema.channels, suspendedAt: schema.users.suspendedAt })
    .from(schema.deliveries)
    .innerJoin(schema.channels, eq(schema.channels.id, schema.deliveries.channelId))
    .innerJoin(schema.users, eq(schema.users.id, schema.channels.userId))
    .where(and(eq(schema.deliveries.status, 'pending'), lte(schema.deliveries.nextAttemptAt, new Date())))
    .orderBy(schema.deliveries.createdAt)
    .limit(500)
  if (!due.length) return 0

  const items = await loadAlertItems([...new Set(due.map(d => d.delivery.alertId))])
  const byChannel = new Map<string, typeof due>()
  for (const d of due) {
    const list = byChannel.get(d.channel.id) ?? []
    list.push(d)
    byChannel.set(d.channel.id, list)
  }

  let sent = 0
  for (const group of byChannel.values()) {
    const channel = group[0]!.channel
    if (channel.disabledAt || group[0]!.suspendedAt) {
      await db.update(schema.deliveries).set({ status: 'failed', lastError: channel.disabledAt ? 'channel disabled' : 'account suspended' })
        .where(inArray(schema.deliveries.id, group.map(g => g.delivery.id)))
      continue
    }
    for (let i = 0; i < group.length; i += 10) {
      const chunk = group.slice(i, i + 10)
      const chunkItems = chunk.map(c => items.get(c.delivery.alertId)).filter((x): x is AlertItem => Boolean(x))
      if (!chunkItems.length) continue
      const intro = chunkItems.length > 1 ? `${chunkItems.length} new alerts` : undefined
      let result
      try {
        result = await sendToChannelRow(channel, chunkItems, intro)
      }
      catch (err) {
        result = { ok: false, permanent: false, error: errorMessage(err) }
      }
      const ids = chunk.map(c => c.delivery.id)
      if (result.ok) {
        sent += ids.length
        await db.update(schema.deliveries).set({ status: 'sent', sentAt: new Date(), attempts: sql`${schema.deliveries.attempts} + 1` })
          .where(inArray(schema.deliveries.id, ids))
      }
      else {
        const attempts = chunk[0]!.delivery.attempts + 1
        const delay = retryDelaysMinutes[attempts - 1]
        await db.update(schema.deliveries).set({
          attempts,
          lastError: (result.error ?? '').slice(0, 500),
          status: delay === undefined || result.permanent ? 'failed' : 'pending',
          nextAttemptAt: new Date(Date.now() + (delay ?? 0) * 60000),
        }).where(inArray(schema.deliveries.id, ids))
      }
    }
  }
  return sent
}

// Daily digests go out at each watch's chosen UTC hour.
export async function processDigests(now = new Date()) {
  const db = useDb()
  const hour = now.getUTCHours()
  const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
  const watches = await db.select().from(schema.watches).where(and(
    eq(schema.watches.mode, 'daily'),
    eq(schema.watches.digestHour, hour),
    notSuspended(schema.watches.userId),
    // Typed operators, not a raw sql template: postgres.js cannot send a bare Date.
    or(isNull(schema.watches.lastDigestAt), lt(schema.watches.lastDigestAt, dayStart)),
  ))
  for (const watch of watches) {
    const pending = await db.select({ id: schema.alerts.id }).from(schema.alerts).where(and(
      eq(schema.alerts.watchId, watch.id),
      eq(schema.alerts.digest, true),
      isNull(schema.alerts.digestSentAt),
    ))
    await db.update(schema.watches).set({ lastDigestAt: now }).where(eq(schema.watches.id, watch.id))
    if (!pending.length) continue
    const items = [...(await loadAlertItems(pending.map(p => p.id))).values()]
    const channels = await db.select({ channel: schema.channels }).from(schema.watchChannels)
      .innerJoin(schema.channels, eq(schema.channels.id, schema.watchChannels.channelId))
      .where(and(eq(schema.watchChannels.watchId, watch.id), isNull(schema.channels.disabledAt)))
    for (const { channel } of channels) {
      await sendToChannelRow(channel, items, `Daily digest for "${watch.name}": ${items.length} alert${items.length === 1 ? '' : 's'}`)
    }
    await db.update(schema.alerts).set({ digestSentAt: now }).where(inArray(schema.alerts.id, pending.map(p => p.id)))
  }
}

export async function processHeartbeats() {
  const db = useDb()
  const weekAgo = new Date(Date.now() - 7 * 24 * 3600 * 1000)
  const channels = await db.select().from(schema.channels).where(and(eq(schema.channels.heartbeat, true), isNull(schema.channels.disabledAt), notSuspended(schema.channels.userId)))
  if (!channels.length) return
  const [ingested] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.cves).where(gte(schema.cves.ingestedAt, weekAgo))
  const stale = await staleSources()
  for (const channel of channels) {
    const [alerts] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.deliveries)
      .where(and(eq(schema.deliveries.channelId, channel.id), gte(schema.deliveries.createdAt, weekAgo)))
    const health = stale.length ? `Stale sources: ${stale.join(', ')}.` : 'All sources healthy.'
    await sendToChannelRow(channel, [], `CveWatch weekly check-in: ${ingested?.n ?? 0} vulnerability records processed and ${alerts?.n ?? 0} alerts sent to this channel in the last 7 days. ${health}`)
  }
}

export async function staleSources(now = Date.now()): Promise<string[]> {
  const db = useDb()
  const rows = await db.select().from(schema.sources)
  const stale: string[] = []
  for (const [name, minutes] of Object.entries(sourceStaleAfterMinutes)) {
    const row = rows.find(r => r.name === name)
    if (!row?.lastSuccessAt || now - row.lastSuccessAt.getTime() > minutes * 60000) stale.push(name)
  }
  return stale
}
