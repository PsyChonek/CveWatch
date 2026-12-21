import { and, eq, exists, gte, inArray, isNotNull, isNull, lte, notInArray, or, sql } from 'drizzle-orm'
import { cveEvent, storedEvent } from '../../shared/alert-event'
import { checkinTemplateFor } from '../../shared/checkin'
import type { CheckinData } from '../../shared/checkin'
import type { AlertEvent } from '../../shared/alert-event'
import { epssMoveRouter } from '../../shared/cve-changes'
import type { EpssMove, EpssMoveRouter } from '../../shared/cve-changes'
import { insightView } from '../../shared/insight'
import { routeAllows, storedConditions, storedMatch } from '../../shared/routes'
import type { ChannelRoute, RouteSubject } from '../../shared/routes'
import { digestSchedule, heartbeatSchedule, scheduleDue } from '../../shared/schedule'
import type { Schedule } from '../../shared/schedule'
import { planNewAlert } from '../../shared/triage'
import type { NewAlertPlan } from '../../shared/triage'
import type { ChannelType } from '../../shared/types'
import { computeVerdict } from '../../shared/verdict'
import type { VerdictResult } from '../../shared/verdict'
import { insertDeliveries, loadRoutes } from './alert-delivery'
import type { AlertItem, ChannelSecret, SendResult } from './channels'
import { groupAlertItems, sendCheckinToChannel, sendToChannel } from './channels'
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
const maxMatchedByLength = 500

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
  event: AlertEvent
  subjectKey: string
  cveId?: string
  releaseId?: string
  matchedBy: string
}, triage?: NewTriage): Promise<boolean> {
  const db = useDb()
  const plan: NewAlertPlan = triage?.plan ?? { status: 'none', action: 'deliver' }
  // A daily or weekly watch collects alerts into its digest, which filters per channel when it is sent.
  const digest = plan.action === 'digest' || (plan.action !== 'record' && watch.mode !== 'instant')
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

// An alert that exists already gets the deliveries that the routes of `routes` allow now
// and that it does not have yet. Used when a CVE's EPSS rose: a channel whose route held
// the alert back on its EPSS condition may take it now. Left alone: an alert still waiting
// for its verdict (triage delivers it with the CVE as it is then), a digest alert (the
// digest routes it when it is sent) and one the relevance check suppressed. `note` (why it
// is sent now) is added to how it matched, so the history keeps the original reason.
async function rerouteAlert(watch: WatchRow, routes: ChannelRoute[], subject: Extract<RouteSubject, { kind: 'cve' | 'kev' }>, values: { kind: 'cve' | 'kev', event: AlertEvent, subjectKey: string }, note: string | undefined): Promise<boolean> {
  const db = useDb()
  const [alert] = await db.select().from(schema.alerts).where(and(
    eq(schema.alerts.watchId, watch.id),
    eq(schema.alerts.kind, values.kind),
    eq(schema.alerts.subjectKey, values.subjectKey),
  ))
  if (!alert || alert.digest || alert.triageStatus === 'pending') return false
  if (watch.aiTriage === 'suppress' && alert.verdict === 'not_relevant') return false
  const have = new Set((await db.select({ channelId: schema.deliveries.channelId }).from(schema.deliveries)
    .where(eq(schema.deliveries.alertId, alert.id))).map(d => d.channelId))
  const open = routes.filter(r => !have.has(r.channelId))
  const verdict = watch.aiTriage === 'off' ? null : alert.verdict
  // The new deliveries carry the event that opened them, so the message says why it comes now.
  if (!open.length || !(await insertDeliveries(db, alert.id, open, { ...subject, verdict }, values.event))) return false
  // The message says why it arrives now. Capped, since each threshold crossed adds a note.
  if (note && !alert.matchedBy.includes(note)) {
    const matchedBy = `${alert.matchedBy}; then ${note}`
    if (matchedBy.length <= maxMatchedByLength) await db.update(schema.alerts).set({ matchedBy }).where(eq(schema.alerts.id, alert.id))
  }
  return true
}

// Narrows createCveAlerts for alerts that are not about a new or updated record.
interface CveAlertScope {
  // Alert on CVEs of any age; otherwise a CVE alert needs a CVE published lately.
  anyAge?: boolean
  // The channels a watch may alert for one CVE, out of its routes; null skips the watch.
  // All of them when left out.
  routes?: (watch: WatchRow, routes: ChannelRoute[], cveId: string) => ChannelRoute[] | null
  // Added to how the watch matched, so the message says why the CVE alerts now.
  note?: (cveId: string) => string
  // When the watch has an alert for the CVE already, add the deliveries its routes allow
  // now (rerouteAlert) instead of doing nothing.
  reroute?: boolean
  // Why the alerts come. Left out: `kev` for KEV additions, else new or updated by the
  // CVE's age (cveEvent).
  event?: AlertEvent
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
      const event = scope.event ?? (kind === 'kev' ? 'kev' : cveEvent(row.publishedAt))
      for (const target of watches) {
        const { watch } = target
        if (kind === 'kev' && !watch.filters.notifyKev) continue
        const routes = scope.routes ? scope.routes(watch, target.routes, row.id) : target.routes
        if (!routes) continue
        const result = matchCve(watch.rules, watch.filters, cve)
        if (!result.matched) continue
        const note = scope.note?.(row.id)
        const matchedBy = note ? `${result.by}, ${note}` : result.by
        const triage = watch.aiTriage === 'off' ? undefined : newAlertTriage(watch, cve, insights.get(row.id) ?? null, aiAvailable)
        const values = { kind, event, subjectKey: row.id, cveId: row.id, matchedBy }
        if (await createAlert(watch, routes, { kind, cve }, values, triage)) created++
        else if (scope.reroute && await rerouteAlert(watch, routes, { kind, cve }, values, note)) created++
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

export type { EpssMove }

const percentText = (value: number) => `${(value * 100).toFixed(1)}%`

// A watch with a minimum EPSS skipped the CVEs scored below it, and the CVE feeds do not
// come back to them when only the score moves. So a CVE whose EPSS rose past a watch's
// minimum, or past the minimum of one of its routes, alerts now, whatever its age: a jump
// in exploitation odds is news for an old CVE too. A watch has one alert per CVE; when it
// exists already (a route held it back, or it came before the CVE had a score) the
// channels the rise opens get it as a new delivery (rerouteAlert). A first score only
// alerts CVEs from the new-CVE window, like the record feeds.
export async function createEpssAlerts(moves: EpssMove[]) {
  const started = Date.now()
  const routers = new Map<string, EpssMoveRouter<ChannelRoute>>()
  for (const { watch, routes } of await enabledWatchesWithChannels()) {
    const router = epssMoveRouter(watch, routes)
    if (router) routers.set(watch.id, router)
  }
  if (!routers.size) return 0
  const checks = [...routers.values()]
  const byId = new Map(moves.filter(m => checks.some(check => check(m))).map(m => [m.id, m]))
  logger.info('epss moves checked', { moves: moves.length, watches: routers.size, candidates: byId.size, ms: Date.now() - started })
  if (!byId.size) return 0
  // The routes are read again for the alerts, so a channel unlinked in between is left out.
  const routes = (watch: WatchRow, links: ChannelRoute[], cveId: string) => {
    const opened = routers.get(watch.id)?.(byId.get(cveId)!)
    if (!opened) return null
    const ids = new Set(opened.map(r => r.channelId))
    const current = links.filter(l => ids.has(l.channelId))
    return current.length ? current : null
  }
  const note = (cveId: string) => {
    const move = byId.get(cveId)!
    return move.from === null ? `first EPSS score ${percentText(move.to)}` : `EPSS ${percentText(move.from)} to ${percentText(move.to)}`
  }
  const ids = (first: boolean) => [...byId.values()].filter(m => (m.from === null) === first).map(m => m.id)
  return await createCveAlerts(ids(false), 'cve', { anyAge: true, routes, note, reroute: true, event: 'epss' })
    + await createCveAlerts(ids(true), 'cve', { routes, note, reroute: true, event: 'epss' })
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
      if (await createAlert(watch, routes, { kind: 'release' }, { kind: 'release', event: 'release', subjectKey: `${row.repo}@${row.tag}`, releaseId: row.id, matchedBy: result.by })) created++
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

export function cveAlertItem(row: CveRow, kind: 'cve' | 'kev', event: AlertEvent, watchName: string, matchedBy: string): AlertItem {
  return {
    kind,
    event,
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
    event: 'release',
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
      const item = { ...cveAlertItem(r.cve, r.alert.kind, storedEvent(r.alert.event, r.alert.kind), r.watchName, r.alert.matchedBy), ...triageParts(r.alert, r.aiTriage, r.cve, r.insight) }
      out.set(r.alert.id, { watchId, item, subject: { kind: r.alert.kind, cve: toMatchable(r.cve), verdict: r.aiTriage === 'off' ? null : r.alert.verdict } })
    }
    else if (r.release) {
      out.set(r.alert.id, { watchId, item: releaseAlertItem(r.release, r.watchName, r.alert.matchedBy), subject: { kind: 'release' } })
    }
  }
  return out
}

export async function sendToChannelRow(channel: ChannelRow, items: AlertItem[], intro?: string) {
  const secret = decryptJson<ChannelSecret>(channel.secret)
  const result = await sendToChannel(channel.type as ChannelType, secret, items, {
    intro,
    telegramToken: process.env.NUXT_TELEGRAM_BOT_TOKEN,
  })
  return await recordSend(channel, result)
}

// The weekly check-in with the channel's own text, or `template` when given (a test of an
// unsaved draft).
export async function sendCheckinToChannelRow(channel: ChannelRow, data: CheckinData, template?: string | null) {
  const secret = decryptJson<ChannelSecret>(channel.secret)
  const type = channel.type as ChannelType
  const text = checkinTemplateFor(template ?? channel.checkinTemplate, type)
  return await recordSend(channel, await sendCheckinToChannel(type, secret, text, data, process.env.NUXT_TELEGRAM_BOT_TOKEN))
}

// Every send counts toward the channel's health: a success resets the failure count, a
// permanent failure or too many in a row disable the channel.
async function recordSend(channel: ChannelRow, result: SendResult) {
  const db = useDb()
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

// The message template of each watch and channel pair, by "watchId:channelId": the watch's
// own text for that channel, else the channel's default, else none (the built-in text).
async function loadTemplates(channelIds: string[]): Promise<Map<string, string | null>> {
  const rows = await useDb()
    .select({ watchId: schema.watchChannels.watchId, channelId: schema.watchChannels.channelId, template: schema.watchChannels.template, fallback: schema.channels.template })
    .from(schema.watchChannels)
    .innerJoin(schema.channels, eq(schema.channels.id, schema.watchChannels.channelId))
    .where(and(inArray(schema.watchChannels.channelId, channelIds), or(isNotNull(schema.watchChannels.template), isNotNull(schema.channels.template))))
  return new Map(rows.map(r => [`${r.watchId}:${r.channelId}`, r.template ?? r.fallback]))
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
    const attemptsById = new Map(group.map(g => [g.delivery.id, g.delivery.attempts]))
    if (channel.disabledAt || group[0]!.suspendedAt) {
      await db.update(schema.deliveries).set({ status: 'failed', lastError: channel.disabledAt ? 'channel disabled' : 'account suspended' })
        .where(inArray(schema.deliveries.id, group.map(g => g.delivery.id)))
      continue
    }
    // The template belongs to the watch and channel pair, and a send can mix watches. A
    // delivery with an event of its own (an EPSS rise) says that instead of the alert's.
    const entries = group.flatMap((c) => {
      const alert = alerts.get(c.delivery.alertId)
      if (!alert) return []
      const event = c.delivery.event ? storedEvent(c.delivery.event, alert.item.kind) : alert.item.event
      return [{ item: { ...alert.item, event, template: templates.get(`${alert.watchId}:${c.channel.id}`) ?? null }, ref: c.delivery.id }]
    })
    // A delivery whose CVE or release row is gone has nothing to send; failing it keeps it
    // from sitting at the head of the queue (oldest first) on every run.
    const orphans = group.filter(c => !alerts.has(c.delivery.alertId)).map(c => c.delivery.id)
    if (orphans.length) await db.update(schema.deliveries).set({ status: 'failed', lastError: 'alert data missing' }).where(inArray(schema.deliveries.id, orphans))
    // Webhook receivers get one item per alert, as documented.
    const messages = channel.groupAlerts && channel.type !== 'webhook'
      ? groupAlertItems(entries, channel.template)
      : entries.map(e => ({ item: e.item, refs: [e.ref] }))
    for (let i = 0; i < messages.length; i += 10) {
      const chunk = messages.slice(i, i + 10)
      const chunkItems = chunk.map(m => m.item)
      const intro = chunkItems.length > 1 ? `${chunkItems.length} alerts` : undefined
      let result
      try {
        result = await sendToChannelRow(channel, chunkItems, intro)
      }
      catch (err) {
        result = { ok: false, permanent: false, error: errorMessage(err) }
      }
      const ids = chunk.flatMap(m => m.refs)
      if (result.ok) {
        sent += ids.length
        await db.update(schema.deliveries).set({ status: 'sent', sentAt: new Date(), attempts: sql`${schema.deliveries.attempts} + 1` })
          .where(inArray(schema.deliveries.id, ids))
      }
      else {
        const attempts = (attemptsById.get(ids[0]!) ?? 0) + 1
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

// Whether a schedule is due now. A stored time zone the runtime does not know (it was
// valid when saved) skips that one row with a warning instead of stopping the whole run.
function due(schedule: Schedule, now: Date, lastSentAt: Date | null, what: Record<string, string>): boolean {
  try {
    return scheduleDue(schedule, now, lastSentAt)
  }
  catch (err) {
    logger.warn('schedule check failed', { ...what, timeZone: schedule.timeZone, error: errorMessage(err) })
    return false
  }
}

// Digests go out at each watch's chosen hour in its own time zone: every day, or on its
// weekday for a weekly watch (shared/schedule.ts). Every alert with `digest = true` is
// sent here, whatever the watch's mode is now: a daily or weekly watch collects them, and
// an instant watch has them when its mode was switched or when triage downgrades an
// alert to the digest (those go out daily). `send` is a seam for tests.
//
// Triage runs first, so alerts still waiting for their verdict are decided before the
// digest is built (the ones it cannot decide go out unchecked), and each item carries
// its verdict.
//
// A digest counts as sent when at least one channel took it, or when no channel was left
// to send to. If every send failed the alerts stay unsent and the watch is tried again
// at the next run (every 15 minutes) for as long as its digest hour lasts, and again at
// the next scheduled time (the next day, or the next week for a weekly watch) if that was
// not enough. When only some channels failed the digest is still
// marked sent: the alerts have no per-channel record, resending would repeat the digest
// on the channels that got it, and a failing channel is already counted, shown in the
// app and disabled after repeated failures (sendToChannelRow).
export async function processDigests(now = new Date(), send: typeof sendToChannelRow = sendToChannelRow, triage: { client?: InsightClient } = {}) {
  const db = useDb()
  const pendingDigest = db.select({ one: sql`1` }).from(schema.alerts).where(and(
    eq(schema.alerts.watchId, schema.watches.id),
    eq(schema.alerts.digest, true),
    isNull(schema.alerts.digestSentAt),
  ))
  // The hour depends on each watch's time zone, so the database narrows to the watches
  // that have a digest at all and the schedule is checked here.
  const candidates = await db.select().from(schema.watches).where(and(
    notSuspended(schema.watches.teamId),
    or(inArray(schema.watches.mode, ['daily', 'weekly']), exists(pendingDigest)),
  ))
  const watches = candidates.filter(w => due(digestSchedule(w), now, w.lastDigestAt, { watch: w.id }))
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
      // The watch's text for this channel, else the channel's default.
      const items = alerts.filter(a => routeAllows(route, a.subject, how)).map(a => ({ ...a.item, template: template ?? channel.template }))
      if (!items.length) continue
      attempted++
      let ok = false
      try {
        ok = (await send(channel, items, `${watch.mode === 'weekly' ? 'Weekly' : 'Daily'} digest for "${watch.name}": ${items.length} alert${items.length === 1 ? '' : 's'}`)).ok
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

// The weekly check-in, on each channel's weekday and hour in its time zone. Runs every 15
// minutes with the digests. It is sent once per week whether or not the channel took it:
// a failing channel already shows its error in the app, and a retry every 15 minutes
// would only add to its failure count. `send` is a seam for tests.
export async function processHeartbeats(now = new Date(), send: typeof sendCheckinToChannelRow = sendCheckinToChannelRow) {
  const db = useDb()
  const candidates = await db.select().from(schema.channels).where(and(eq(schema.channels.heartbeat, true), isNull(schema.channels.disabledAt), notSuspended(schema.channels.teamId)))
  const channels = candidates.filter(c => due(heartbeatSchedule(c), now, c.lastHeartbeatAt, { channel: c.id }))
  for (const channel of channels) {
    const data = await checkinData(channel, now)
    await db.update(schema.channels).set({ lastHeartbeatAt: now }).where(eq(schema.channels.id, channel.id))
    try {
      await send(channel, data)
    }
    catch (err) {
      logger.warn('check-in send threw', { channel: channel.id, error: errorMessage(err) })
    }
  }
}

// The numbers of one channel's check-in: the seven days before `now`.
export async function checkinData(channel: Pick<ChannelRow, 'id' | 'name'>, now = new Date()): Promise<CheckinData> {
  const db = useDb()
  const weekAgo = new Date(now.getTime() - 7 * 24 * 3600 * 1000)
  const [ingested] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.cves).where(gte(schema.cves.ingestedAt, weekAgo))
  const [kev] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.cves).where(gte(schema.cves.kevAddedAt, isoDay(weekAgo)))
  const [alerts] = await db.select({
    n: sql<number>`count(*)::int`,
    critical: sql<number>`(count(*) filter (where ${schema.cves.cvssSeverity} = 'CRITICAL'))::int`,
    high: sql<number>`(count(*) filter (where ${schema.cves.cvssSeverity} = 'HIGH'))::int`,
  }).from(schema.deliveries)
    .innerJoin(schema.alerts, eq(schema.alerts.id, schema.deliveries.alertId))
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .where(and(eq(schema.deliveries.channelId, channel.id), gte(schema.deliveries.createdAt, weekAgo)))
  const [watches] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.watchChannels)
    .innerJoin(schema.watches, eq(schema.watches.id, schema.watchChannels.watchId))
    .where(and(eq(schema.watchChannels.channelId, channel.id), eq(schema.watches.enabled, true)))
  return {
    channel: channel.name,
    from: isoDay(weekAgo),
    to: isoDay(now),
    records: ingested?.n ?? 0,
    newKev: kev?.n ?? 0,
    alerts: alerts?.n ?? 0,
    critical: alerts?.critical ?? 0,
    high: alerts?.high ?? 0,
    watches: watches?.n ?? 0,
    stale: await staleSources(now.getTime()),
    url: `${siteUrl()}/app`,
  }
}

const isoDay = (date: Date) => date.toISOString().slice(0, 10)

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
