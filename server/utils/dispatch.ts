import { and, eq, exists, gte, inArray, isNotNull, isNull, lt, lte, notInArray, or, sql } from 'drizzle-orm'
import { epssRoseThrough } from '../../shared/cve-changes'
import { insightView } from '../../shared/insight'
import { routeAllows, storedConditions, storedMatch } from '../../shared/routes'
import type { ChannelRoute, RouteSubject } from '../../shared/routes'
import { planNewAlert } from '../../shared/triage'
import type { NewAlertPlan } from '../../shared/triage'
import type { ChannelType } from '../../shared/types'
import { computeVerdict } from '../../shared/verdict'
import type { VerdictResult } from '../../shared/verdict'
import { insertDeliveries, loadRoutes } from './alert-delivery'
import type { AlertItem, ChannelSecret } from './channels'
import { sendToChannel } from './channels'
import { decryptJson } from './crypto'
import { useDb, schema } from './db'
import { getInsights, insightEnabled, storedInsightOf } from './insight'
import type { InsightClient, StoredInsight } from './insight'
import { errorMessage, logger } from './logger'
import { matchCve, matchRelease } from './matcher'
import type { CveRow } from './store'
import { sourceStaleAfterMinutes, toMatchable } from './store'
import { runAlertTriage, verdictColumns } from './triage'

// A CVE published longer ago than this does not alert as "new" when it is
// merely updated; it can still alert when CISA adds it to KEV.
const newCveWindowDays = 30
const retryDelaysMinutes = [1, 5, 30, 120, 360]
const disableAfterFailures = 20

type WatchRow = typeof schema.watches.$inferSelect
type ChannelRow = typeof schema.channels.$inferSelect

// A team whose owner is suspended gets no new alerts, digests or heartbeats.
function notSuspended(teamId: typeof schema.watches.teamId | typeof schema.channels.teamId) {
  const db = useDb()
  return notInArray(teamId, db.select({ id: schema.teams.id }).from(schema.teams)
    .innerJoin(schema.users, eq(schema.users.id, schema.teams.ownerId))
    .where(isNotNull(schema.users.suspendedAt)))
}

function siteUrl(): string {
  return (process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000').replace(/\/$/, '')
}

interface WatchTarget {
  watch: WatchRow
  // The watch's enabled channels with their routes.
  routes: ChannelRoute[]
}

async function enabledWatchesWithChannels(): Promise<WatchTarget[]> {
  const db = useDb()
  const watches = await db.select().from(schema.watches).where(and(eq(schema.watches.enabled, true), notSuspended(schema.watches.teamId)))
  if (!watches.length) return []
  const routes = await loadRoutes(watches.map(w => w.id))
  return watches.map(w => ({ watch: w, routes: routes.get(w.id) ?? [] }))
}

// How a new alert starts out under the watch's relevance check (shared/triage.ts). The
// verdict is only kept on the alert when it is final; while the insight is still to come
// the alert is created without one.
interface NewTriage {
  plan: NewAlertPlan
  verdict: VerdictResult | null
}

function newAlertTriage(watch: WatchRow, cve: ReturnType<typeof toMatchable>, insight: StoredInsight | null, aiAvailable: boolean): NewTriage {
  const verdict = computeVerdict({ cve, insight: insight ? { fields: insight.fields, conflict: insight.conflict } : null, profile: watch.profile })
  const plan = planNewAlert({ mode: watch.aiTriage, verdict, hasInsight: insight !== null, aiAvailable })
  return { plan, verdict: plan.status === 'done' ? verdict : null }
}

// Deliveries are made for the channels whose route lets the alert through. An alert that
// no route accepts is still recorded, so the watch history shows it. With the relevance
// check on, a CVE alert may start `pending` (waiting for its insight, and without
// deliveries unless the mode is label), be moved to the digest or be recorded only.
async function createAlert(watch: WatchRow, routes: ChannelRoute[], subject: RouteSubject, values: {
  kind: 'cve' | 'kev' | 'release'
  subjectKey: string
  cveId?: string
  releaseId?: string
  matchedBy: string
}, triage?: NewTriage): Promise<boolean> {
  const db = useDb()
  const plan: NewAlertPlan = triage?.plan ?? { status: 'none', action: 'deliver' }
  // A daily watch collects alerts into its digest, which filters per channel when it is sent.
  const digest = plan.action === 'digest' || (plan.action !== 'record' && watch.mode === 'daily')
  const [alert] = await db.insert(schema.alerts)
    .values({ watchId: watch.id, digest, triageStatus: plan.status, ...verdictColumns(triage?.verdict ?? null), ...values })
    .onConflictDoNothing()
    .returning({ id: schema.alerts.id })
  if (!alert) return false
  if (!digest && plan.action === 'deliver') {
    await insertDeliveries(db, alert.id, routes, subject.kind === 'release' ? subject : { ...subject, verdict: triage?.verdict?.verdict ?? null })
  }
  return true
}

// Narrows createCveAlerts for alerts that are not about a new or updated record.
interface CveAlertScope {
  // Alert on CVEs of any age; otherwise a CVE alert needs a CVE published lately.
  anyAge?: boolean
  // The watches that may alert on a CVE; every enabled watch when left out.
  eligible?: (watch: WatchRow, cveId: string) => boolean
  // Added to how the watch matched, so the message says why the CVE alerts now.
  note?: (cveId: string) => string
}

// Records alerts and their deliveries without sending anything.
export async function createCveAlerts(cveIds: string[], kind: 'cve' | 'kev', scope: CveAlertScope = {}) {
  if (!cveIds.length) return 0
  const db = useDb()
  const watches = await enabledWatchesWithChannels()
  if (!watches.length) return 0
  const newCutoff = Date.now() - newCveWindowDays * 24 * 3600 * 1000
  let created = 0
  const triaged = watches.some(w => w.watch.aiTriage !== 'off')
  const aiAvailable = insightEnabled()
  for (let i = 0; i < cveIds.length; i += 500) {
    const rows = await db.select().from(schema.cves).where(inArray(schema.cves.id, cveIds.slice(i, i + 500)))
    // Stored insights for the whole batch in one query, and only when some watch uses them.
    const insights = triaged ? await getInsights(rows) : new Map<string, StoredInsight>()
    for (const row of rows) {
      if (row.state !== 'PUBLISHED') continue
      if (kind === 'cve' && !scope.anyAge && row.publishedAt && row.publishedAt.getTime() < newCutoff) continue
      // One object per CVE, shared by every watch, so its condition facts are built once.
      const cve = toMatchable(row)
      for (const { watch, routes } of watches) {
        if (kind === 'kev' && !watch.filters.notifyKev) continue
        if (scope.eligible && !scope.eligible(watch, row.id)) continue
        const result = matchCve(watch.rules, watch.filters, cve)
        if (!result.matched) continue
        const matchedBy = scope.note ? `${result.by}, ${scope.note(row.id)}` : result.by
        const triage = watch.aiTriage === 'off' ? undefined : newAlertTriage(watch, cve, insights.get(row.id) ?? null, aiAvailable)
        if (await createAlert(watch, routes, { kind, cve }, { kind, subjectKey: row.id, cveId: row.id, matchedBy }, triage)) created++
      }
    }
  }
  if (created) logger.info('alerts created', { kind, created })
  return created
}

export async function dispatchCveAlerts(cveIds: string[], kind: 'cve' | 'kev') {
  const created = await createCveAlerts(cveIds, kind)
  if (created) {
    await processDeliveries()
    kickTriage()
  }
  return created
}

// EPSS of one CVE in the previous and the current daily score file.
export interface EpssMove {
  id: string
  from: number
  to: number
}

const percentText = (value: number) => `${(value * 100).toFixed(1)}%`

// A watch with a minimum EPSS skipped the CVEs scored below it, and the CVE feeds do
// not come back to them when only the score moves. So a CVE whose EPSS rose past a
// watch's minimum alerts that watch now, whatever its age: a jump in exploitation odds
// is news for an old CVE too. A watch alerts once per CVE, so one that already alerted
// (for example before the CVE had a score, which passes the filter) stays quiet.
export async function createEpssAlerts(moves: EpssMove[]) {
  const db = useDb()
  const watched = await db.select({ filters: schema.watches.filters }).from(schema.watches).where(eq(schema.watches.enabled, true))
  const minimums = [...new Set(watched.map(w => w.filters.minEpss ?? null).filter((v): v is number => v !== null))]
  const byId = new Map(moves.filter(m => minimums.some(min => epssRoseThrough(m.from, m.to, min))).map(m => [m.id, m]))
  if (!byId.size) return 0
  return createCveAlerts([...byId.keys()], 'cve', {
    anyAge: true,
    eligible: (watch, cveId) => {
      const move = byId.get(cveId)
      const min = watch.filters.minEpss ?? null
      return move !== undefined && min !== null && epssRoseThrough(move.from, move.to, min)
    },
    note: (cveId) => {
      const move = byId.get(cveId)!
      return `EPSS ${percentText(move.from)} to ${percentText(move.to)}`
    },
  })
}

export async function dispatchEpssAlerts(moves: EpssMove[]) {
  const created = await createEpssAlerts(moves)
  if (created) {
    await processDeliveries()
    kickTriage()
  }
  return created
}

// Starts the triage of alerts that wait for their insight without holding up the ingest
// run that created them: a model call can take half a minute. Whatever this misses, the
// triage:alerts task picks up within a minute.
export function kickTriage() {
  void runAlertTriage()
    .then(run => (run.resolved || run.failedOpen ? processDeliveries() : undefined))
    .catch(err => logger.warn('alert triage after ingest failed', { error: errorMessage(err) }))
}

export async function createReleaseAlerts(releaseIds: string[]) {
  if (!releaseIds.length) return 0
  const db = useDb()
  const watches = await enabledWatchesWithChannels()
  const rows = await db.select().from(schema.releases).where(inArray(schema.releases.id, releaseIds))
  let created = 0
  for (const row of rows) {
    for (const { watch, routes } of watches) {
      const result = matchRelease(watch.rules, watch.filters, row)
      if (!result.matched) continue
      if (await createAlert(watch, routes, { kind: 'release' }, { kind: 'release', subjectKey: `${row.repo}@${row.tag}`, releaseId: row.id, matchedBy: result.by })) created++
    }
  }
  return created
}

export async function dispatchReleaseAlerts(releaseIds: string[]) {
  const created = await createReleaseAlerts(releaseIds)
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

interface LoadedAlert {
  item: AlertItem
  watchId: string
  // What routes are checked against.
  subject: RouteSubject
}

// The stored verdict and the insight belong in a message only for a watch that has the
// relevance check on: switching it off means no AI text reaches its channels.
function triageParts(alert: typeof schema.alerts.$inferSelect, aiTriage: WatchRow['aiTriage'], cve: CveRow, insight: typeof schema.cveInsights.$inferSelect | null): Pick<AlertItem, 'verdict' | 'insight'> {
  if (aiTriage === 'off') return { verdict: null, insight: null }
  const stored = storedInsightOf(cve, insight ?? undefined)
  return {
    verdict: alert.verdict ? { value: alert.verdict, rule: alert.verdictRule ?? '', reason: alert.verdictReason ?? '', facts: alert.verdictFacts } : null,
    insight: stored ? insightView(stored) : null,
  }
}

export async function loadAlerts(alertIds: string[]): Promise<Map<string, LoadedAlert>> {
  const db = useDb()
  const out = new Map<string, LoadedAlert>()
  if (!alertIds.length) return out
  const rows = await db
    .select({ alert: schema.alerts, watchName: schema.watches.name, aiTriage: schema.watches.aiTriage, cve: schema.cves, release: schema.releases, insight: schema.cveInsights })
    .from(schema.alerts)
    .innerJoin(schema.watches, eq(schema.watches.id, schema.alerts.watchId))
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .leftJoin(schema.cveInsights, eq(schema.cveInsights.cveId, schema.alerts.cveId))
    .leftJoin(schema.releases, eq(schema.releases.id, schema.alerts.releaseId))
    .where(inArray(schema.alerts.id, alertIds))
  for (const r of rows) {
    const watchId = r.alert.watchId
    if (r.cve && r.alert.kind !== 'release') {
      const item = { ...cveAlertItem(r.cve, r.alert.kind, r.watchName, r.alert.matchedBy), ...triageParts(r.alert, r.aiTriage, r.cve, r.insight) }
      out.set(r.alert.id, { watchId, item, subject: { kind: r.alert.kind, cve: toMatchable(r.cve), verdict: r.aiTriage === 'off' ? null : r.alert.verdict } })
    }
    else if (r.release) {
      out.set(r.alert.id, { watchId, item: releaseAlertItem(r.release, r.watchName, r.alert.matchedBy), subject: { kind: 'release' } })
    }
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

// Message templates by "watchId:channelId" for the given channels.
async function loadTemplates(channelIds: string[]): Promise<Map<string, string | null>> {
  const rows = await useDb()
    .select({ watchId: schema.watchChannels.watchId, channelId: schema.watchChannels.channelId, template: schema.watchChannels.template })
    .from(schema.watchChannels)
    .where(and(inArray(schema.watchChannels.channelId, channelIds), isNotNull(schema.watchChannels.template)))
  return new Map(rows.map(r => [`${r.watchId}:${r.channelId}`, r.template]))
}

// Sends due deliveries, grouped per channel so a burst becomes one message.
export async function processDeliveries() {
  const db = useDb()
  const due = await db
    .select({ delivery: schema.deliveries, channel: schema.channels, suspendedAt: schema.users.suspendedAt })
    .from(schema.deliveries)
    .innerJoin(schema.channels, eq(schema.channels.id, schema.deliveries.channelId))
    .innerJoin(schema.teams, eq(schema.teams.id, schema.channels.teamId))
    .innerJoin(schema.users, eq(schema.users.id, schema.teams.ownerId))
    .where(and(eq(schema.deliveries.status, 'pending'), lte(schema.deliveries.nextAttemptAt, new Date())))
    .orderBy(schema.deliveries.createdAt)
    .limit(500)
  if (!due.length) return 0

  const alerts = await loadAlerts([...new Set(due.map(d => d.delivery.alertId))])
  const templates = await loadTemplates([...new Set(due.map(d => d.channel.id))])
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
      // The template belongs to the watch and channel pair, and a chunk can mix watches.
      const chunkItems = chunk.flatMap((c) => {
        const alert = alerts.get(c.delivery.alertId)
        return alert ? [{ ...alert.item, template: templates.get(`${alert.watchId}:${c.channel.id}`) ?? null }] : []
      })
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

// Digests go out at each watch's chosen UTC hour. Every alert with `digest = true` is
// sent here, whatever the watch's mode is now: a daily watch collects them, and an
// instant watch has them when its mode was switched or when triage downgrades an alert
// to the digest. `send` is a seam for tests.
//
// Triage runs first, so alerts still waiting for their verdict are decided before the
// digest is built (the ones it cannot decide go out unchecked), and each item carries
// its verdict.
//
// A digest counts as sent when at least one channel took it, or when no channel was left
// to send to. If every send failed the alerts stay unsent and the watch is tried again
// at the next run (every 15 minutes) for as long as its digest hour lasts, and again the
// next day if that was not enough. When only some channels failed the digest is still
// marked sent: the alerts have no per-channel record, resending would repeat the digest
// on the channels that got it, and a failing channel is already counted, shown in the
// app and disabled after repeated failures (sendToChannelRow).
export async function processDigests(now = new Date(), send: typeof sendToChannelRow = sendToChannelRow, triage: { client?: InsightClient } = {}) {
  const db = useDb()
  const hour = now.getUTCHours()
  const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
  const pendingDigest = db.select({ one: sql`1` }).from(schema.alerts).where(and(
    eq(schema.alerts.watchId, schema.watches.id),
    eq(schema.alerts.digest, true),
    isNull(schema.alerts.digestSentAt),
  ))
  const watches = await db.select().from(schema.watches).where(and(
    eq(schema.watches.digestHour, hour),
    notSuspended(schema.watches.teamId),
    // Typed operators, not a raw sql template: postgres.js cannot send a bare Date.
    or(isNull(schema.watches.lastDigestAt), lt(schema.watches.lastDigestAt, dayStart)),
    or(eq(schema.watches.mode, 'daily'), exists(pendingDigest)),
  ))
  for (const watch of watches) {
    try {
      await runAlertTriage({ watchIds: [watch.id], force: true, client: triage.client })
    }
    catch (err) {
      // Fail open: the digest goes out with what it has.
      logger.warn('triage before the digest failed', { watch: watch.id, error: errorMessage(err) })
    }
    const pending = await db.select({ id: schema.alerts.id }).from(schema.alerts).where(and(
      eq(schema.alerts.watchId, watch.id),
      eq(schema.alerts.digest, true),
      isNull(schema.alerts.digestSentAt),
    ))
    if (!pending.length) {
      await db.update(schema.watches).set({ lastDigestAt: now }).where(eq(schema.watches.id, watch.id))
      continue
    }
    const alerts = [...(await loadAlerts(pending.map(p => p.id))).values()]
    const links = await db.select({ channel: schema.channels, conditions: schema.watchChannels.conditions, match: schema.watchChannels.match, template: schema.watchChannels.template }).from(schema.watchChannels)
      .innerJoin(schema.channels, eq(schema.channels.id, schema.watchChannels.channelId))
      .where(and(eq(schema.watchChannels.watchId, watch.id), isNull(schema.channels.disabledAt)))
    let attempted = 0
    let failed = 0
    for (const { channel, conditions, match, template } of links) {
      // Each channel gets the part of the digest its route lets through.
      const route = storedConditions(conditions)
      const how = storedMatch(match)
      const items = alerts.filter(a => routeAllows(route, a.subject, how)).map(a => ({ ...a.item, template }))
      if (!items.length) continue
      attempted++
      let ok = false
      try {
        ok = (await send(channel, items, `Daily digest for "${watch.name}": ${items.length} alert${items.length === 1 ? '' : 's'}`)).ok
      }
      catch (err) {
        logger.warn('digest send threw', { watch: watch.id, channel: channel.id, error: errorMessage(err) })
      }
      if (!ok) failed++
    }
    if (attempted > 0 && failed === attempted) {
      logger.warn('digest not sent, trying again at the next run', { watch: watch.id, channels: attempted })
      continue
    }
    if (failed) logger.warn('digest sent to some channels only', { watch: watch.id, failed, channels: attempted })
    await db.update(schema.watches).set({ lastDigestAt: now }).where(eq(schema.watches.id, watch.id))
    await db.update(schema.alerts).set({ digestSentAt: now }).where(inArray(schema.alerts.id, pending.map(p => p.id)))
  }
}

export async function processHeartbeats() {
  const db = useDb()
  const weekAgo = new Date(Date.now() - 7 * 24 * 3600 * 1000)
  const channels = await db.select().from(schema.channels).where(and(eq(schema.channels.heartbeat, true), isNull(schema.channels.disabledAt), notSuspended(schema.channels.teamId)))
  if (!channels.length) return
  const [ingested] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.cves).where(gte(schema.cves.ingestedAt, weekAgo))
  const stale = await staleSources()
  for (const channel of channels) {
    const [alerts] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.deliveries)
      .where(and(eq(schema.deliveries.channelId, channel.id), gte(schema.deliveries.createdAt, weekAgo)))
    const health = stale.length ? `Stale sources: ${stale.join(', ')}.` : 'All sources healthy.'
    await sendToChannelRow(channel, [], `CVEWatch weekly check-in: ${ingested?.n ?? 0} vulnerability records processed and ${alerts?.n ?? 0} alerts sent to this channel in the last 7 days. ${health}`)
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
