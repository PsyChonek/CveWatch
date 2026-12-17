import Anthropic from '@anthropic-ai/sdk'
import { createHash } from 'node:crypto'
import { and, eq, gte, inArray, isNotNull, ne, notInArray, or, sql } from 'drizzle-orm'
import {
  buildInsightMessage, insightConflict, insightFieldsSchema, insightJsonSchema, insightPromptVersion, insightSystemPrompt, storedInsightFields,
} from '../../shared/insight'
import type { InsightFields, InsightSubject } from '../../shared/insight'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'
import type { CveRow } from './store'

// The LLM insight of a CVE (shared/insight.ts), made once and shared by every user.
// The feature is off until NUXT_ANTHROPIC_API_KEY is set: no calls, no errors, and an
// insight is simply absent, which the verdict treats as unsure. The model sees only the
// public text of one CVE inside a delimited data block, never a watch, a profile or a user.
// Nothing here ever throws into the caller: a failed insight is a missing insight.

// The cheapest model of the Claude 5 family; NUXT_AI_MODEL overrides it. It has to support
// structured outputs and `output_config.effort`.
export const defaultInsightModel = 'claude-haiku-5-5'

// Thinking counts toward max_tokens, so leave room for it next to the ~250 token answer.
const maxTokens = 2048
const requestTimeoutMs = 30_000
// A run stops here whatever is left: the task runs every five minutes.
const runBudgetMs = 4 * 60_000
const maxConsecutiveFailures = 3
// A CVE the model failed on is not asked again for this long (until the process restarts).
const failureBackoffMs = 6 * 3600_000
const recentAlertDays = 7
const recentKevDays = 30

export interface InsightConfig {
  enabled: boolean
  apiKey: string
  model: string
  // At most this many insights per task run, and per UTC day. Together they cap the bill.
  runCap: number
  dailyCap: number
}

function intFrom(raw: string | undefined, fallback: number, min: number, max: number): number {
  const value = Number(raw)
  return raw !== undefined && raw !== '' && Number.isFinite(value) ? Math.min(Math.max(Math.trunc(value), min), max) : fallback
}

export function insightConfig(env: NodeJS.ProcessEnv = process.env): InsightConfig {
  const apiKey = env.NUXT_ANTHROPIC_API_KEY?.trim() ?? ''
  return {
    enabled: apiKey !== '',
    apiKey,
    model: env.NUXT_AI_MODEL?.trim() || defaultInsightModel,
    runCap: intFrom(env.NUXT_AI_INSIGHT_RUN_CAP, 50, 0, 500),
    dailyCap: intFrom(env.NUXT_AI_INSIGHT_DAILY_CAP, 1000, 0, 20_000),
  }
}

// The part of the SDK client this module uses, so a test can stand in for it.
export interface InsightClient {
  messages: { create: (params: Anthropic.MessageCreateParamsNonStreaming) => Promise<Anthropic.Message> }
}

let cachedClient: { key: string, client: InsightClient } | undefined

// One retry (the SDK's own, for rate limits, 5xx and dropped connections) and a timeout.
function defaultClient(config: InsightConfig): InsightClient {
  if (cachedClient?.key !== config.apiKey) {
    cachedClient = { key: config.apiKey, client: new Anthropic({ apiKey: config.apiKey, timeout: requestTimeoutMs, maxRetries: 1 }) as unknown as InsightClient }
  }
  return cachedClient.client
}

export type InsightRequestResult
  = | { ok: true, fields: InsightFields, inputTokens: number, outputTokens: number }
    | { ok: false, reason: 'refusal' | 'truncated' | 'invalid', inputTokens: number, outputTokens: number }

// One model call. Throws what the SDK throws (network, status); anything the model
// returns that is not exactly the form we asked for comes back as `ok: false`.
export async function requestInsight(client: InsightClient, model: string, subject: InsightSubject): Promise<InsightRequestResult> {
  const response = await client.messages.create({
    model,
    max_tokens: maxTokens,
    system: insightSystemPrompt,
    messages: [{ role: 'user', content: buildInsightMessage(subject) }],
    // Low effort: this is reading comprehension against a fixed form, not a hard problem.
    output_config: { effort: 'low', format: { type: 'json_schema', schema: insightJsonSchema } },
  })
  const usage = { inputTokens: response.usage.input_tokens, outputTokens: response.usage.output_tokens }
  if (response.stop_reason === 'refusal') return { ok: false, reason: 'refusal', ...usage }
  if (response.stop_reason === 'max_tokens') return { ok: false, reason: 'truncated', ...usage }
  const text = response.content.map(block => (block.type === 'text' ? block.text : '')).join('')
  let json: unknown
  try {
    json = JSON.parse(text)
  }
  catch {
    return { ok: false, reason: 'invalid', ...usage }
  }
  const parsed = insightFieldsSchema.safeParse(json)
  return parsed.success ? { ok: true, fields: parsed.data, ...usage } : { ok: false, reason: 'invalid', ...usage }
}

// SHA-256 of the title, a newline and the description. The candidate query computes the
// same value in SQL, so keep the two in step.
export function descriptionHash(title: string | null, description: string): string {
  return createHash('sha256').update(`${title ?? ''}\n${description}`, 'utf8').digest('hex')
}

const hashSql = sql`encode(sha256(convert_to(coalesce(${schema.cves.title}, '') || chr(10) || ${schema.cves.description}, 'UTF8')), 'hex')`

export function subjectOf(row: CveRow): InsightSubject {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    products: row.affected.map(a => [a.vendor, a.product].filter(v => v && v.toLowerCase() !== 'n/a').join(' ')).filter(Boolean),
  }
}

export interface StoredInsight {
  cveId: string
  fields: InsightFields
  // The text and the CVSS vector disagree (shared/insight.ts, insightConflict).
  conflict: boolean
  model: string
  promptVersion: number
  createdAt: Date
}

type InsightRow = typeof schema.cveInsights.$inferSelect

// The stored insight when it still fits the CVE: same text, same prompt version.
export function storedInsightOf(row: CveRow, found: InsightRow | undefined): StoredInsight | null {
  if (!found || found.promptVersion !== insightPromptVersion || found.descriptionHash !== descriptionHash(row.title, row.description)) return null
  const fields = storedInsightFields(found.fields)
  return fields ? { cveId: found.cveId, fields, conflict: found.conflict, model: found.model, promptVersion: found.promptVersion, createdAt: found.createdAt } : null
}

async function loadInsight(row: CveRow): Promise<StoredInsight | null> {
  const [found] = await useDb().select().from(schema.cveInsights).where(eq(schema.cveInsights.cveId, row.id))
  return storedInsightOf(row, found)
}

// Read only: what is stored and still valid, never a model call. For pages and tools that
// show an insight if there is one.
export async function getInsight(cveId: string): Promise<StoredInsight | null> {
  try {
    const [row] = await useDb().select().from(schema.cves).where(eq(schema.cves.id, cveId))
    return row ? await loadInsight(row) : null
  }
  catch (err) {
    logger.warn('insight lookup failed', { cve: cveId, error: errorMessage(err) })
    return null
  }
}

// The same for many CVEs in one query. A CVE without a valid insight is not in the map.
export async function getInsights(rows: CveRow[]): Promise<Map<string, StoredInsight>> {
  const out = new Map<string, StoredInsight>()
  if (!rows.length) return out
  try {
    const found = await useDb().select().from(schema.cveInsights).where(inArray(schema.cveInsights.cveId, rows.map(r => r.id)))
    const byId = new Map(found.map(f => [f.cveId, f]))
    for (const row of rows) {
      const insight = storedInsightOf(row, byId.get(row.id))
      if (insight) out.set(row.id, insight)
    }
  }
  catch (err) {
    logger.warn('insight lookup failed', { cves: rows.length, error: errorMessage(err) })
  }
  return out
}

// True when a new insight can be made (a key is set). Without one, waiting for an insight
// is pointless.
export function insightEnabled(): boolean {
  return insightConfig().enabled
}

function startOfUtcDay(): Date {
  const now = new Date()
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
}

async function insightsMadeToday(): Promise<number> {
  const [row] = await useDb().select({ n: sql<number>`count(*)::int` }).from(schema.cveInsights).where(gte(schema.cveInsights.createdAt, startOfUtcDay()))
  return row?.n ?? 0
}

const failedUntil = new Map<string, number>()

function remember(cveId: string) {
  if (failedUntil.size > 2000) failedUntil.clear()
  failedUntil.set(cveId, Date.now() + failureBackoffMs)
}

function backedOff(): string[] {
  const now = Date.now()
  for (const [id, until] of failedUntil) if (until <= now) failedUntil.delete(id)
  return [...failedUntil.keys()]
}

export type InsightOutcome
  = | { status: 'stored', insight: StoredInsight }
    | { status: 'failed' | 'capped' }

let capLoggedOn = ''

async function compute(row: CveRow, config: InsightConfig, client: InsightClient): Promise<InsightOutcome> {
  if (failedUntil.has(row.id) && failedUntil.get(row.id)! > Date.now()) return { status: 'failed' }
  if (await insightsMadeToday() >= config.dailyCap) {
    const today = startOfUtcDay().toISOString()
    if (capLoggedOn !== today) {
      capLoggedOn = today
      logger.warn('insight daily cap reached, no more insights until 00:00 UTC', { cap: config.dailyCap })
    }
    return { status: 'capped' }
  }
  const started = Date.now()
  try {
    const out = await requestInsight(client, config.model, subjectOf(row))
    if (!out.ok) {
      remember(row.id)
      logger.warn('insight discarded', { cve: row.id, model: config.model, reason: out.reason, inputTokens: out.inputTokens, outputTokens: out.outputTokens })
      return { status: 'failed' }
    }
    const conflict = insightConflict(out.fields, { av: row.cvssAv })
    const values = {
      descriptionHash: descriptionHash(row.title, row.description),
      model: config.model,
      promptVersion: insightPromptVersion,
      fields: out.fields,
      conflict,
      inputTokens: out.inputTokens,
      outputTokens: out.outputTokens,
    }
    const [saved] = await useDb().insert(schema.cveInsights)
      .values({ cveId: row.id, ...values })
      .onConflictDoUpdate({ target: schema.cveInsights.cveId, set: { ...values, createdAt: new Date() } })
      .returning()
    failedUntil.delete(row.id)
    logger.info('insight stored', { cve: row.id, model: config.model, conflict, inputTokens: out.inputTokens, outputTokens: out.outputTokens, ms: Date.now() - started })
    return { status: 'stored', insight: { cveId: row.id, fields: out.fields, conflict, model: config.model, promptVersion: insightPromptVersion, createdAt: saved!.createdAt } }
  }
  catch (err) {
    remember(row.id)
    logger.warn('insight request failed', { cve: row.id, model: config.model, status: err instanceof Anthropic.APIError ? err.status : undefined, error: errorMessage(err), ms: Date.now() - started })
    return { status: 'failed' }
  }
}

// Two callers asking for the same CVE at once (the task and a dispatch) share one call.
const inFlight = new Map<string, Promise<InsightOutcome>>()

async function computeOnce(row: CveRow, config: InsightConfig, client: InsightClient): Promise<InsightOutcome> {
  let pending = inFlight.get(row.id)
  if (!pending) {
    pending = compute(row, config, client).finally(() => inFlight.delete(row.id))
    inFlight.set(row.id, pending)
  }
  return await pending
}

// The insight of a CVE: the stored one when it is still valid, otherwise a new one when
// the feature is on and the caps allow. Null means "no insight", whatever the reason
// (off, capped, failed, unknown CVE); it never throws, so a verdict can always fall back
// to unsure. `options.client` is for tests.
export async function ensureInsight(cveId: string, options: { client?: InsightClient } = {}): Promise<StoredInsight | null> {
  try {
    const [row] = await useDb().select().from(schema.cves).where(eq(schema.cves.id, cveId))
    if (!row) return null
    const current = await loadInsight(row)
    if (current) return current
    const config = insightConfig()
    if (!options.client && !config.enabled) return null
    const outcome = await computeOnce(row, config, options.client ?? defaultClient(config))
    return outcome.status === 'stored' ? outcome.insight : null
  }
  catch (err) {
    logger.warn('insight lookup failed', { cve: cveId, error: errorMessage(err) })
    return null
  }
}

// Published CVEs that matched an alert in the last week, plus KEV entries added in the
// last month, whose insight is missing or no longer fits. KEV first, then the newest.
export async function insightCandidates(limit: number, skip: string[]): Promise<CveRow[]> {
  const db = useDb()
  const alertsSince = new Date(Date.now() - recentAlertDays * 24 * 3600 * 1000)
  const kevSince = new Date(Date.now() - recentKevDays * 24 * 3600 * 1000).toISOString().slice(0, 10)
  const alerted = await db.selectDistinct({ id: schema.alerts.cveId }).from(schema.alerts)
    .where(and(isNotNull(schema.alerts.cveId), gte(schema.alerts.createdAt, alertsSince)))
    .limit(5000)
  const alertedIds = alerted.map(a => a.id!).filter(Boolean)

  const rows = await db.select({ cve: schema.cves }).from(schema.cves)
    .leftJoin(schema.cveInsights, eq(schema.cveInsights.cveId, schema.cves.id))
    .where(and(
      eq(schema.cves.state, 'PUBLISHED'),
      or(
        sql`${schema.cveInsights.cveId} is null`,
        ne(schema.cveInsights.promptVersion, insightPromptVersion),
        sql`${schema.cveInsights.descriptionHash} <> ${hashSql}`,
      ),
      or(gte(schema.cves.kevAddedAt, kevSince), alertedIds.length ? inArray(schema.cves.id, alertedIds) : undefined),
      skip.length ? notInArray(schema.cves.id, skip) : undefined,
    ))
    .orderBy(sql`(${schema.cves.kevAddedAt} is not null) desc`, sql`${schema.cves.updatedAt} desc nulls last`)
    .limit(limit)
  return rows.map(r => r.cve)
}

export interface InsightRunDeps {
  config: InsightConfig
  remainingToday: () => Promise<number>
  candidates: (limit: number, skip: string[]) => Promise<CveRow[]>
  compute: (row: CveRow) => Promise<InsightOutcome>
  now: () => number
}

export interface InsightRun {
  computed: number
  failed: number
  // Why nothing was tried, when nothing was.
  skipped?: 'off' | 'run cap is 0' | 'daily cap reached'
}

// One pass of the triage:insight task. Bounded three ways: the per-run cap, what is left
// of the daily cap, and a time budget; and it stops early when the API keeps failing, so a
// bad key or a wrong model name costs three calls, not fifty.
export async function fillInsights(deps: InsightRunDeps): Promise<InsightRun> {
  const { config } = deps
  if (!config.enabled) return { computed: 0, failed: 0, skipped: 'off' }
  if (config.runCap <= 0) return { computed: 0, failed: 0, skipped: 'run cap is 0' }
  const limit = Math.min(config.runCap, await deps.remainingToday())
  if (limit <= 0) return { computed: 0, failed: 0, skipped: 'daily cap reached' }

  const deadline = deps.now() + runBudgetMs
  const rows = await deps.candidates(limit, backedOff())
  let computed = 0
  let failed = 0
  let inARow = 0
  for (const row of rows.slice(0, limit)) {
    if (deps.now() > deadline) break
    const outcome = await deps.compute(row)
    if (outcome.status === 'stored') {
      computed++
      inARow = 0
    }
    else if (outcome.status === 'capped') {
      break
    }
    else {
      failed++
      if (++inARow >= maxConsecutiveFailures) break
    }
  }
  return { computed, failed }
}

let running = false

export async function runInsightTask(): Promise<InsightRun> {
  const config = insightConfig()
  if (!config.enabled) return { computed: 0, failed: 0, skipped: 'off' }
  if (running) return { computed: 0, failed: 0 }
  running = true
  try {
    const client = defaultClient(config)
    const run = await fillInsights({
      config,
      remainingToday: async () => Math.max(0, config.dailyCap - await insightsMadeToday()),
      candidates: insightCandidates,
      compute: row => computeOnce(row, config, client),
      now: Date.now,
    })
    if (run.computed || run.failed) logger.info('insight run finished', { computed: run.computed, failed: run.failed, model: config.model })
    return run
  }
  finally {
    running = false
  }
}
