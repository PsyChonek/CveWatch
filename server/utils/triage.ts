import { and, eq, inArray } from 'drizzle-orm'
import type { ChannelRoute } from '../../shared/routes'
import { decideTriage, triageExpired } from '../../shared/triage'
import type { TriageAction, TriageStatus } from '../../shared/triage'
import { computeVerdict } from '../../shared/verdict'
import type { VerdictResult } from '../../shared/verdict'
import { insertDeliveries, loadRoutes } from './alert-delivery'
import { useDb, schema } from './db'
import { ensureInsight, getInsights, insightEnabled } from './insight'
import type { InsightClient, StoredInsight } from './insight'
import { errorMessage, logger } from './logger'
import type { CveRow } from './store'
import { toMatchable } from './store'

// The triage task: decides the alerts that were created without a verdict because their
// CVE had no insight yet (shared/triage.ts, planNewAlert). It asks for the insight, computes
// the verdict, then delivers, moves the alert to the digest or records it, by the watch's
// mode. Fail open throughout: an alert never stays pending past the timeout, and an error,
// a missing key or a refused call all end in "deliver as before".
//
// Model calls are bounded per run (a count, a time budget, a few at a time) and never made
// inside a database transaction; the transaction only claims the alert and writes its
// deliveries, so two runs that meet on one alert cannot deliver it twice.

type AlertRow = typeof schema.alerts.$inferSelect
type WatchRow = typeof schema.watches.$inferSelect

// What the alert columns hold for a verdict. Kept next to the rest of triage so creation
// (dispatch.ts) and resolution write the same shape.
export function verdictColumns(verdict: VerdictResult | null) {
  if (!verdict) return {}
  return {
    verdict: verdict.verdict,
    verdictRule: verdict.rule,
    verdictFacts: verdict.facts,
    verdictReason: verdict.reason,
    verdictReasonKey: verdict.reasonKey,
    verdictReasonParams: verdict.reasonParams,
  }
}

interface Waiting {
  alert: AlertRow
  watch: WatchRow
  suspended: boolean
  cve: CveRow | null
}

interface Resolution {
  status: TriageStatus
  verdict: VerdictResult | null
  action: TriageAction
}

// Alerts handled in one pass. A backlog bigger than this is a bug elsewhere, and the
// oldest (the ones about to expire) come first.
const batchLimit = 500
// Model calls made at once.
const concurrency = 4

export interface TriageConfig {
  // At most this many insights are asked for in one run; the rest waits for the next.
  runCap: number
  // No new calls are started after this long into a run.
  budgetMs: number
}

export function triageConfig(env: NodeJS.ProcessEnv = process.env): TriageConfig {
  const cap = Number(env.NUXT_AI_TRIAGE_RUN_CAP)
  return {
    runCap: env.NUXT_AI_TRIAGE_RUN_CAP !== undefined && env.NUXT_AI_TRIAGE_RUN_CAP !== '' && Number.isFinite(cap) ? Math.min(Math.max(Math.trunc(cap), 0), 200) : 20,
    budgetMs: 45_000,
  }
}

export interface TriageOptions {
  // Only these watches: the digest settles one watch before it is sent.
  watchIds?: string[]
  // Decide everything that is pending now. What cannot get an insight (no key, a refused
  // call, a spent cap) goes out unchecked instead of waiting for a later run.
  force?: boolean
  // A stand-in for the model client, for tests.
  client?: InsightClient
  now?: Date
}

export interface TriageRun {
  // Alerts that got a verdict and went where it says.
  resolved: number
  // Alerts that went out without one: expired, or the check broke.
  failedOpen: number
  // Alerts still waiting for a later run.
  deferred: number
  // Insights asked for.
  modelCalls: number
}

function verdictFor(row: CveRow, insight: StoredInsight | null, watch: WatchRow): VerdictResult {
  return computeVerdict({
    cve: toMatchable(row),
    insight: insight ? { fields: insight.fields, conflict: insight.conflict } : null,
    profile: watch.profile,
  })
}

// Claims the alert (only while it is still pending) and, for a delivery, writes its
// deliveries in the same transaction. Returns false when another run got there first.
async function settle(w: Waiting, routes: ChannelRoute[], r: Resolution): Promise<boolean> {
  return await useDb().transaction(async (tx) => {
    const [claimed] = await tx.update(schema.alerts)
      .set({
        triageStatus: r.status,
        ...verdictColumns(r.verdict),
        ...(r.action === 'digest' ? { digest: true } : r.action === 'record' ? { digest: false } : {}),
      })
      .where(and(eq(schema.alerts.id, w.alert.id), eq(schema.alerts.triageStatus, 'pending')))
      .returning({ digest: schema.alerts.digest })
    if (!claimed) return false
    // A daily or weekly watch's alert stays in its digest; a suspended account gets nothing.
    if (r.action === 'deliver' && !claimed.digest && !w.suspended && w.cve && w.alert.kind !== 'release') {
      await insertDeliveries(tx, w.alert.id, routes, { kind: w.alert.kind, cve: toMatchable(w.cve), verdict: r.verdict?.verdict ?? null })
    }
    return true
  })
}

const failOpen: Resolution = { status: 'timed_out', verdict: null, action: 'deliver' }

export async function runAlertTriage(options: TriageOptions = {}): Promise<TriageRun> {
  const run: TriageRun = { resolved: 0, failedOpen: 0, deferred: 0, modelCalls: 0 }
  // The scheduled run and the one after ingest must not pile up behind a slow model call.
  if (!options.force) {
    if (running) return run
    running = true
  }
  try {
    await pass(options, run)
  }
  finally {
    if (!options.force) running = false
  }
  if (run.resolved || run.failedOpen || run.modelCalls) logger.info('alert triage finished', { ...run })
  return run
}

let running = false

async function pass(options: TriageOptions, run: TriageRun) {
  const db = useDb()
  const now = options.now ?? new Date()
  const rows = await db
    .select({ alert: schema.alerts, watch: schema.watches, suspendedAt: schema.users.suspendedAt, cve: schema.cves })
    .from(schema.alerts)
    .innerJoin(schema.watches, eq(schema.watches.id, schema.alerts.watchId))
    .innerJoin(schema.teams, eq(schema.teams.id, schema.watches.teamId))
    .innerJoin(schema.users, eq(schema.users.id, schema.teams.ownerId))
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .where(and(eq(schema.alerts.triageStatus, 'pending'), options.watchIds ? inArray(schema.alerts.watchId, options.watchIds) : undefined))
    .orderBy(schema.alerts.createdAt)
    .limit(batchLimit)
  if (!rows.length) return
  const all: Waiting[] = rows.map(r => ({ alert: r.alert, watch: r.watch, suspended: r.suspendedAt !== null, cve: r.cve }))
  const routes = await loadRoutes([...new Set(all.map(w => w.watch.id))])
  const routesOf = (w: Waiting) => routes.get(w.watch.id) ?? []

  // One alert's resolution. An error here is not allowed to hold the alert back: try to
  // let it out unchecked, and if even that fails it stays pending for the next run.
  async function finish(w: Waiting, r: Resolution, counter: 'resolved' | 'failedOpen') {
    try {
      if (await settle(w, routesOf(w), r)) run[counter]++
    }
    catch (err) {
      logger.warn('alert triage could not settle an alert', { alert: w.alert.id, error: errorMessage(err) })
      if (r === failOpen) return
      try {
        if (await settle(w, routesOf(w), failOpen)) run.failedOpen++
      }
      catch (again) {
        logger.warn('alert triage could not let an alert out', { alert: w.alert.id, error: errorMessage(again) })
      }
    }
  }

  const waiting: Waiting[] = []
  for (const w of all) {
    // No CVE row left to show, or the check was switched off while the alert waited: nothing to decide.
    if (!w.cve) await finish(w, { status: 'timed_out', verdict: null, action: 'record' }, 'failedOpen')
    else if (w.watch.aiTriage === 'off') await finish(w, { status: 'none', verdict: null, action: 'deliver' }, 'resolved')
    else if (triageExpired(w.alert.createdAt, now)) await finish(w, failOpen, 'failedOpen')
    else waiting.push(w)
  }
  if (!waiting.length) return

  const byCve = new Map<string, Waiting[]>()
  for (const w of waiting) byCve.set(w.cve!.id, [...(byCve.get(w.cve!.id) ?? []), w])
  const insights = await getInsights([...byCve.values()].map(group => group[0]!.cve!))

  const canAsk = Boolean(options.client) || insightEnabled()
  const config = triageConfig()
  const deadline = Date.now() + config.budgetMs
  const missing = [...byCve.keys()].filter(id => !insights.has(id))
  const skipped = new Set<string>()
  for (let i = 0; i < missing.length; i += concurrency) {
    const chunk = missing.slice(i, i + concurrency)
    if (!canAsk) break
    // A forced run (the digest is about to go out) ignores the budget: waiting is not an option.
    const room = options.force ? chunk.length : Math.max(0, Math.min(chunk.length, config.runCap - run.modelCalls))
    const ask = Date.now() > deadline && !options.force ? [] : chunk.slice(0, room)
    for (const id of chunk.filter(c => !ask.includes(c))) skipped.add(id)
    run.modelCalls += ask.length
    // ensureInsight never throws: a failure is a missing insight, which the verdict reads as unsure.
    const made = await Promise.all(ask.map(id => ensureInsight(id, { client: options.client })))
    ask.forEach((id, index) => {
      const insight = made[index]
      if (insight) insights.set(id, insight)
    })
  }

  for (const [cveId, group] of byCve) {
    // Not asked for yet (a spent budget, not a missing key): the next run will.
    if (skipped.has(cveId) && !options.force) {
      run.deferred += group.length
      continue
    }
    const insight = insights.get(cveId) ?? null
    for (const w of group) {
      try {
        const verdict = verdictFor(w.cve!, insight, w.watch)
        await finish(w, { status: 'done', verdict, action: decideTriage(w.watch.aiTriage, verdict.verdict) }, 'resolved')
      }
      catch (err) {
        logger.warn('alert triage could not compute a verdict', { alert: w.alert.id, error: errorMessage(err) })
        await finish(w, failOpen, 'failedOpen')
      }
    }
  }
}
