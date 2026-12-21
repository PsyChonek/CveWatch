import { createHash } from 'node:crypto'
import { and, desc, eq, gte, inArray, or, sql } from 'drizzle-orm'
import type { z } from 'zod'
import { storedEvent } from '../../shared/alert-event'
import { routeAllows } from '../../shared/routes'
import type { ChannelRoute } from '../../shared/routes'
import { mergeProfile } from '../../shared/profile'
import type { ProfilePatch, WatchProfile } from '../../shared/profile'
import { alertOutcome, decideTriage } from '../../shared/triage'
import type { Feedback } from '../../shared/triage'
import { defaultAiTriage, defaultFilters } from '../../shared/types'
import type { AiTriage, MatchableCve, WatchFilters } from '../../shared/types'
import { watchInputSchema } from '../../shared/validation'
import type { channelPatchSchema, previewInputSchema, WatchInput } from '../../shared/validation'
import { computeVerdict, verdictView } from '../../shared/verdict'
import type { VerdictValue } from '../../shared/verdict'
import { isUuid, notFound, ownedChannel, ownedWatch, ownedWatchByKey } from './auth'
import { namesByCve } from './cve-query'
import { useDb, schema } from './db'
import { getInsights } from './insight'
import type { StoredInsight } from './insight'
import { matchCve, prefilterTerms } from './matcher'
import { keywordStats } from './preview-stats'
import type { KeywordStats } from './preview-stats'
import type { CveRow } from './store'
import { toMatchable } from './store'
import { assertWatchLimit, ownChannelIds, routesOf, setWatchChannels, watchValues, withKeyConflict } from './watch-write'

// The watch, channel and preview operations behind the UI's /api routes, the stable
// /api/v1 routes and the MCP tools. Callers have authenticated, checked the role and
// validated; every function here still scopes by the team, and a watch or channel of
// another team is a 404.

// Who is acting: the team the data belongs to and the member who made the change.
export interface Actor { teamId: string, userId: string }

export async function listWatches(teamId: string) {
  const db = useDb()
  const watches = await db.select().from(schema.watches).where(eq(schema.watches.teamId, teamId)).orderBy(schema.watches.createdAt)
  if (!watches.length) return []
  const ids = watches.map(w => w.id)
  const links = await db.select().from(schema.watchChannels).where(inArray(schema.watchChannels.watchId, ids))
  const monthAgo = new Date(Date.now() - 30 * 24 * 3600 * 1000)
  const counts = await db.select({ watchId: schema.alerts.watchId, n: sql<number>`count(*)::int` })
    .from(schema.alerts)
    .where(and(inArray(schema.alerts.watchId, ids), gte(schema.alerts.createdAt, monthAgo)))
    .groupBy(schema.alerts.watchId)
  return watches.map(w => ({
    ...w,
    channelIds: links.filter(l => l.watchId === w.id).map(l => l.channelId),
    routes: routesOf(links.filter(l => l.watchId === w.id)),
    alertsLast30Days: counts.find(c => c.watchId === w.id)?.n ?? 0,
  }))
}

export async function getWatch(teamId: string, id: string) {
  const watch = await ownedWatch(teamId, id)
  const links = await useDb().select().from(schema.watchChannels).where(eq(schema.watchChannels.watchId, watch.id))
  return { ...watch, channelIds: links.map(l => l.channelId), routes: routesOf(links) }
}

export async function createWatch(actor: Actor, input: WatchInput) {
  await assertWatchLimit(actor.teamId)
  const channelIds = await ownChannelIds(actor.teamId, input.channelIds)
  const [watch] = await withKeyConflict(() => useDb().insert(schema.watches).values({ teamId: actor.teamId, userId: actor.userId, ...watchValues(input) }).returning())
  const routes = await setWatchChannels(watch!.id, channelIds, input.routes)
  return { ...watch!, channelIds, routes }
}

// The body is read after the ownership check so a stranger gets a 404 whatever they send.
export async function updateWatch(teamId: string, id: string, readInput: () => Promise<WatchInput>) {
  const watch = await ownedWatch(teamId, id)
  const input = await readInput()
  const channelIds = await ownChannelIds(teamId, input.channelIds)
  const [updated] = await withKeyConflict(() => useDb().update(schema.watches)
    .set({ ...watchValues(input), updatedAt: new Date() })
    .where(eq(schema.watches.id, watch.id))
    .returning())
  const routes = await setWatchChannels(watch.id, channelIds, input.routes)
  return { ...updated!, channelIds, routes }
}

// What an agent sends to upsert_watch, with the channel links already mapped to ids and
// routes. Anything left out keeps its value on an existing watch and takes the default
// on a new one; `links` replaces all of a watch's channels when given.
export interface WatchPatch {
  name: string
  rules: WatchInput['rules']
  enabled?: boolean
  filters?: Partial<WatchFilters>
  mode?: WatchInput['mode']
  digestHour?: number
  digestDay?: number
  digestTimeZone?: string
  // Facts to set; null or an empty list forgets one, the rest keep their value.
  profile?: ProfilePatch
  aiTriage?: WatchInput['aiTriage']
  links?: { channelIds: string[], routes: ChannelRoute[] }
}

type StoredWatch = Awaited<ReturnType<typeof getWatch>>

function mergeInput(key: string, patch: WatchPatch, current?: StoredWatch): WatchInput {
  return watchInputSchema.parse({
    key,
    name: patch.name,
    enabled: patch.enabled ?? current?.enabled ?? true,
    rules: patch.rules,
    filters: { ...defaultFilters, ...current?.filters, ...patch.filters },
    mode: patch.mode ?? current?.mode ?? 'instant',
    digestHour: patch.digestHour ?? current?.digestHour ?? 7,
    digestDay: patch.digestDay ?? current?.digestDay,
    digestTimeZone: patch.digestTimeZone ?? current?.digestTimeZone,
    profile: mergeProfile(current?.profile, patch.profile),
    aiTriage: patch.aiTriage ?? current?.aiTriage ?? defaultAiTriage,
    channelIds: patch.links?.channelIds ?? current?.channelIds ?? [],
    routes: patch.links?.routes ?? current?.routes ?? [],
  })
}

// Creates the watch with this key, or updates the one that has it. The key is scoped to
// the team, so two teams can use the same one. Two runs racing on a new key both reach
// the insert; the loser hits the unique index (a 409) and updates instead.
export async function upsertWatch(actor: Actor, key: string, patch: WatchPatch) {
  const db = useDb()
  const find = async () => (await db.select({ id: schema.watches.id }).from(schema.watches)
    .where(and(eq(schema.watches.teamId, actor.teamId), eq(schema.watches.key, key))))[0]
  const update = async (id: string) => await updateWatch(actor.teamId, id, async () => mergeInput(key, patch, await getWatch(actor.teamId, id)))

  const existing = await find()
  if (existing) return { created: false, watch: await update(existing.id) }
  try {
    return { created: true, watch: await createWatch(actor, mergeInput(key, patch)) }
  }
  catch (err) {
    if ((err as { statusCode?: number }).statusCode !== 409) throw err
    const raced = await find()
    if (!raced) throw err
    return { created: false, watch: await update(raced.id) }
  }
}

// The id of one of the team's watches, named by id or by key. Anything else is a 404.
export async function watchIdOf(teamId: string, ref: { id?: string, key?: string }): Promise<string> {
  if (ref.id !== undefined) return (await ownedWatch(teamId, ref.id)).id
  if (ref.key !== undefined) return (await ownedWatchByKey(teamId, ref.key)).id
  return notFound()
}

export async function deleteWatch(teamId: string, id: string) {
  const watch = await ownedWatch(teamId, id)
  await useDb().delete(schema.watches).where(eq(schema.watches.id, watch.id))
}

// The alert history of a watch, with the verdict of the relevance check, where each alert
// ended up (`outcome`) and what the owner said about the verdict.
export async function watchAlerts(teamId: string, id: string) {
  const watch = await ownedWatch(teamId, id)
  const rows = await useDb()
    .select({
      id: schema.alerts.id,
      kind: schema.alerts.kind,
      event: schema.alerts.event,
      subjectKey: schema.alerts.subjectKey,
      matchedBy: schema.alerts.matchedBy,
      createdAt: schema.alerts.createdAt,
      cveTitle: schema.cves.title,
      cvssScore: schema.cves.cvssScore,
      cvssSeverity: schema.cves.cvssSeverity,
      releaseUrl: schema.releases.url,
      digest: schema.alerts.digest,
      digestSentAt: schema.alerts.digestSentAt,
      triageStatus: schema.alerts.triageStatus,
      verdict: schema.alerts.verdict,
      verdictRule: schema.alerts.verdictRule,
      verdictFacts: schema.alerts.verdictFacts,
      verdictReason: schema.alerts.verdictReason,
      verdictReasonKey: schema.alerts.verdictReasonKey,
      verdictReasonParams: schema.alerts.verdictReasonParams,
      feedback: schema.alerts.feedback,
      feedbackAt: schema.alerts.feedbackAt,
      deliveries: sql<number>`(select count(*) from ${schema.deliveries} d where d.alert_id = ${schema.alerts.id})::int`,
    })
    .from(schema.alerts)
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .leftJoin(schema.releases, eq(schema.releases.id, schema.alerts.releaseId))
    .where(eq(schema.alerts.watchId, watch.id))
    .orderBy(desc(schema.alerts.createdAt))
    .limit(100)
  return rows.map(({ digest, digestSentAt, deliveries, verdict, verdictRule, verdictFacts, verdictReason, verdictReasonKey, verdictReasonParams, ...row }) => ({
    ...row,
    event: storedEvent(row.event, row.kind),
    outcome: alertOutcome({ triageStatus: row.triageStatus, digest, digestSentAt, deliveries }),
    verdict: verdict && verdictRule
      ? { value: verdict, rule: verdictRule, facts: verdictFacts, reason: verdictReason ?? '', reasonKey: verdictReasonKey, reasonParams: verdictReasonParams ?? {} }
      : null,
  }))
}

// A member's call on a verdict: it was right, it was wrong, or null to take it back.
// Only alerts that have a verdict can be rated; an alert of another team is a 404. The body
// is read after the ownership check, so a stranger gets a 404 whatever they send.
export async function setAlertFeedback(teamId: string, alertId: string, readInput: () => Promise<{ feedback: Feedback | null }>) {
  if (!isUuid(alertId)) notFound()
  const db = useDb()
  const [alert] = await db.select({ id: schema.alerts.id, verdict: schema.alerts.verdict })
    .from(schema.alerts)
    .innerJoin(schema.watches, eq(schema.watches.id, schema.alerts.watchId))
    .where(and(eq(schema.alerts.id, alertId), eq(schema.watches.teamId, teamId)))
  if (!alert) notFound()
  const { feedback } = await readInput()
  if (alert.verdict === null) throw createError({ statusCode: 422, statusMessage: 'This alert has no verdict to rate' })
  await db.update(schema.alerts).set({ feedback, feedbackAt: feedback ? new Date() : null }).where(eq(schema.alerts.id, alert.id))
  return { id: alert.id, feedback }
}

// Never the secret: the hint is enough to tell channels apart.
const channelColumns = {
  id: schema.channels.id,
  type: schema.channels.type,
  name: schema.channels.name,
  hint: schema.channels.hint,
  heartbeat: schema.channels.heartbeat,
  heartbeatDay: schema.channels.heartbeatDay,
  heartbeatHour: schema.channels.heartbeatHour,
  heartbeatTimeZone: schema.channels.heartbeatTimeZone,
  groupAlerts: schema.channels.groupAlerts,
  template: schema.channels.template,
  checkinTemplate: schema.channels.checkinTemplate,
  lastSuccessAt: schema.channels.lastSuccessAt,
  lastErrorAt: schema.channels.lastErrorAt,
  lastError: schema.channels.lastError,
  disabledAt: schema.channels.disabledAt,
  createdAt: schema.channels.createdAt,
}

export async function listChannels(teamId: string) {
  return await useDb().select(channelColumns).from(schema.channels).where(eq(schema.channels.teamId, teamId)).orderBy(schema.channels.createdAt)
}

// Changes a channel's settings and texts, for the web app, API v1 and MCP alike. Fields
// left out keep their value; `enable` (web app only) turns a disabled channel back on.
// Answers the channel as listChannels shows it, 404 outside the team.
export async function updateChannel(teamId: string, id: string, input: z.output<typeof channelPatchSchema>) {
  const channel = await ownedChannel(teamId, id)
  const { enable, ...fields } = input
  const set = {
    ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined)),
    ...(enable && { disabledAt: null, consecutiveFailures: 0 }),
  }
  const db = useDb()
  if (Object.keys(set).length) await db.update(schema.channels).set(set).where(eq(schema.channels.id, channel.id))
  const [row] = await db.select(channelColumns).from(schema.channels).where(eq(schema.channels.id, channel.id))
  return row ?? notFound()
}

function likePattern(term: string): string {
  return `%${term.replace(/[\\%_]/g, m => `\\${m}`)}%`
}

// What a watch would have caught over the last N days. The heaviest query of the app
// (it scans up to 3,000 rows), so it has its own per-IP bucket on the public route and
// the "heavy" class on /api/v1.
//
// With `options.triage` each match also carries the verdict that profile would give it,
// from the insights that are already stored (the model is never called here), and what
// the triage mode would then do with it. A CVE without a stored insight is "unsure".
export interface PreviewTriage { profile: WatchProfile, mode: AiTriage }

// The triage options of a preview request: a patch on an empty profile, and the mode a
// new watch starts with when none is given.
export function previewTriage(request: { profile?: ProfilePatch, aiTriage?: AiTriage }): PreviewTriage {
  return { profile: mergeProfile({}, request.profile), mode: request.aiTriage ?? defaultAiTriage }
}

const previewDelivery = { deliver: 'sent', digest: 'digest', record: 'not_sent' } as const
type PreviewDelivery = typeof previewDelivery[keyof typeof previewDelivery]

// Counted over the matches listed (at most 100), not over `total`.
function triageSummary(mode: AiTriage, items: { verdict?: { value: VerdictValue }, delivery?: PreviewDelivery }[]) {
  const verdicts = { relevant: 0, unsure: 0, not_relevant: 0 }
  const deliveries = { sent: 0, digest: 0, not_sent: 0 }
  for (const item of items) {
    if (item.verdict) verdicts[item.verdict.value]++
    if (item.delivery) deliveries[item.delivery]++
  }
  return { mode, verdicts, deliveries }
}

// The channels a preview routes its matches to: the routes as they would be saved, with
// each channel's name for the answer.
export interface PreviewRouting { routes: ChannelRoute[], names: Map<string, string> }

// Checks that every channel of the routes is the team's (422 "Unknown channel" otherwise)
// and gives back the routes with the channel names. A linked channel without conditions
// gets every match, like a saved watch.
export async function previewRouting(teamId: string, routes: ChannelRoute[]): Promise<PreviewRouting> {
  const ids = await ownChannelIds(teamId, routes.map(r => r.channelId))
  const rows = ids.length ? await useDb().select({ id: schema.channels.id, name: schema.channels.name }).from(schema.channels).where(inArray(schema.channels.id, ids)) : []
  return { routes, names: new Map(rows.map(r => [r.id, r.name])) }
}

type PreviewOptions = { triage?: PreviewTriage, routing?: PreviewRouting }

export async function previewWatch(input: z.infer<typeof previewInputSchema>, options: PreviewOptions = {}) {
  const since = new Date(Date.now() - input.days * 24 * 3600 * 1000)
  const terms = prefilterTerms(input.rules).map(likePattern)
  const repos = input.rules.filter(r => r.type === 'repo').map(r => likePattern(`github.com/${r.value}`))
  const textConditions = [
    ...terms.map(t => sql`${schema.cves.haystack} ilike ${t}`),
    ...repos.map(r => sql`${schema.cves.references}::text ilike ${r}`),
  ]
  const { triage, routing } = options
  const routingSummary = (counts: Map<string, number>, total: number) => routing?.routes.map(r => ({
    channelId: r.channelId,
    name: routing.names.get(r.channelId) ?? '',
    delivered: counts.get(r.channelId) ?? 0,
    blocked: total - (counts.get(r.channelId) ?? 0),
  }))
  if (!textConditions.length) {
    return { total: 0, items: [], ...(triage ? { triage: triageSummary(triage.mode, []) } : {}), ...(routing ? { routing: routingSummary(new Map(), 0) } : {}), keywords: [] as KeywordStats[] }
  }

  const rows = await useDb().select().from(schema.cves).where(and(
    eq(schema.cves.state, 'PUBLISHED'),
    or(gte(schema.cves.publishedAt, since), gte(schema.cves.kevAddedAt, since.toISOString().slice(0, 10))),
    or(...textConditions),
  )).orderBy(desc(schema.cves.publishedAt)).limit(3000)

  const matched = []
  for (const row of rows) {
    const cve = toMatchable(row)
    const result = matchCve(input.rules, input.filters, cve)
    if (result.matched) matched.push({ row, cve, by: result.by })
  }
  const shown = matched.slice(0, 100)
  const names = await namesByCve(shown.map(m => m.row.id))
  const insights = triage ? await getInsights(shown.map(m => m.row)) : new Map<string, StoredInsight>()
  const verdictOf = (row: CveRow) => {
    const insight = insights.get(row.id)
    const verdict = verdictView(computeVerdict({ cve: toMatchable(row), insight: insight ? { fields: insight.fields, conflict: insight.conflict } : null, profile: triage!.profile }))
    return { verdict, delivery: previewDelivery[decideTriage(triage!.mode, verdict.value)] }
  }
  // Which channels each match would reach. A match the relevance check keeps from going
  // out (digest or not sent) reaches none; past the 100 listed there is no verdict, so
  // those count as sent. A KEV entry is routed as a KEV alert.
  const counts = new Map<string, number>()
  const deliveredTo = (cve: MatchableCve, verdict: { value: VerdictValue } | undefined, delivery: PreviewDelivery | undefined) => {
    if (!routing || (delivery !== undefined && delivery !== 'sent')) return []
    const subject = { kind: cve.kevAddedAt ? 'kev' as const : 'cve' as const, cve, verdict: verdict?.value ?? null }
    const ids = routing.routes.filter(r => routeAllows(r.conditions, subject, r.match)).map(r => r.channelId)
    for (const id of ids) counts.set(id, (counts.get(id) ?? 0) + 1)
    return ids
  }
  const items = shown.map(({ row, cve, by }) => {
    const judged = triage ? verdictOf(row) : undefined
    return {
      ...judged,
      ...(routing ? { deliveredTo: deliveredTo(cve, judged?.verdict, judged?.delivery) } : {}),
      id: row.id,
      title: row.title,
      description: row.description.slice(0, 280),
      publishedAt: row.publishedAt,
      cvssScore: row.cvssScore,
      cvssSeverity: row.cvssSeverity,
      kevAddedAt: row.kevAddedAt,
      epss: row.epss,
      matchedBy: by,
      names: names.get(row.id) ?? [],
    }
  })
  for (const { cve } of matched.slice(100)) deliveredTo(cve, undefined, undefined)
  return {
    total: matched.length,
    items,
    ...(triage ? { triage: triageSummary(triage.mode, items) } : {}),
    ...(routing ? { routing: routingSummary(counts, matched.length) } : {}),
    keywords: keywordStats(input.rules, matched.map(m => m.cve)),
  }
}

// A preview answer for the same team and the same body is kept for 15 minutes, so an
// agent that asks again (or retunes and comes back) does not spend another heavy call:
// the repeat is served from here and counted as a read. Bounded, oldest first out.
const previewCacheTtlMs = 15 * 60 * 1000
const previewCacheMax = 500
const previewCache = new Map<string, { at: number, value: Awaited<ReturnType<typeof previewWatch>> }>()

export function previewCacheKey(teamId: string, input: z.infer<typeof previewInputSchema>, options: PreviewRequestOptions): string {
  const body = JSON.stringify({ input, triage: options.triage ?? null, routes: options.routes ?? null })
  return `${teamId}:${createHash('sha256').update(body).digest('base64url')}`
}

// What a preview request asks for beyond the rules: the triage options and the routes,
// before the routes are checked against the team.
export interface PreviewRequestOptions { triage?: PreviewTriage, routes?: ChannelRoute[] }

export function cachedPreview(key: string) {
  const hit = previewCache.get(key)
  if (!hit) return undefined
  if (Date.now() - hit.at > previewCacheTtlMs) {
    previewCache.delete(key)
    return undefined
  }
  return hit.value
}

// The team-scoped preview behind /api/v1 and MCP: from the cache when the same body was
// previewed lately, else computed and stored.
export async function teamPreview(teamId: string, input: z.infer<typeof previewInputSchema>, options: PreviewRequestOptions) {
  const key = previewCacheKey(teamId, input, options)
  const hit = cachedPreview(key)
  if (hit) return { ...hit, cached: true }
  const routing = options.routes ? await previewRouting(teamId, options.routes) : undefined
  const value = await previewWatch(input, { triage: options.triage, routing })
  previewCache.delete(key)
  previewCache.set(key, { at: Date.now(), value })
  while (previewCache.size > previewCacheMax) previewCache.delete(previewCache.keys().next().value!)
  return { ...value, cached: false }
}
