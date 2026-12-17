import { eq, inArray } from 'drizzle-orm'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import type { Condition } from '../../shared/conditions'
import type { WatchProfile } from '../../shared/profile'
import { alertOutcome } from '../../shared/triage'
import { defaultFilters } from '../../shared/types'
import type { AiTriage } from '../../shared/types'
import { createCveAlerts, processDigests } from '../../server/utils/dispatch'
import type { AlertItem, SendResult } from '../../server/utils/channels'
import { schema, useDb } from '../../server/utils/db'
import { ensureInsight } from '../../server/utils/insight'
import type { InsightClient } from '../../server/utils/insight'
import { runAlertTriage } from '../../server/utils/triage'

// The relevance check around an alert: held, decided, delivered or recorded. Talks to the
// database directly like tests/db/dispatch.test.ts and never to the real model: the key is
// a placeholder so the pipeline believes a model exists, and every call goes to a stand-in.
//   NUXT_DATABASE_URL=postgres://... pnpm test:db
// Everything hangs off two throwaway users and CVE-2099-* rows.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const base = Date.now() % 100000
const tag = `zztriage${Date.now().toString(36)}`

const vectors = {
  local: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
  network: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
}

const answer = (over: Record<string, unknown>) => ({
  summary: 'A flaw in the file handling.',
  attack_path: 'network',
  local_only: false,
  requires_auth: true,
  requires_admin: null,
  requires_user_interaction: null,
  requires_non_default_config: null,
  requires_feature: [],
  component: 'files',
  ...over,
})
const localAnswer = answer({ summary: 'A local user can read other users files.', attack_path: 'local', local_only: true })
const networkAnswer = answer({})

function fakeClient(reply: Record<string, unknown> | Error = networkAnswer) {
  const create = vi.fn(async (_params: unknown) => {
    if (reply instanceof Error) throw reply
    return { content: [{ type: 'text', text: JSON.stringify(reply) }], stop_reason: 'end_turn', usage: { input_tokens: 600, output_tokens: 180 } }
  })
  return { client: { messages: { create } } as unknown as InsightClient, create }
}

run('alert triage', () => {
  const db = useDb()
  let userId: string
  let otherUserId: string
  const channelIds: Record<'a' | 'b' | 'other', string> = { a: '', b: '', other: '' }
  const cveIds: string[] = []
  let counter = 0

  beforeAll(async () => {
    // A key that is never used: it only makes the pipeline believe a model can answer.
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', 'test-key-never-sent-anywhere')
    vi.stubEnv('NUXT_AI_INSIGHT_DAILY_CAP', '')
    vi.stubEnv('NUXT_AI_TRIAGE_RUN_CAP', '')
    const [user] = await db.insert(schema.users).values({ provider: 'test', providerId: tag, name: tag }).returning()
    userId = user!.id
    const [other] = await db.insert(schema.users).values({ provider: 'test', providerId: `${tag}-other`, name: `${tag}-other` }).returning()
    otherUserId = other!.id
    // Teams of of their own with the users' ids, like the migration gives existing users.
    await db.insert(schema.teams).values([{ id: userId, name: tag, ownerId: userId }, { id: otherUserId, name: `${tag}-other`, ownerId: otherUserId }])
    for (const [key, owner] of [['a', userId], ['b', userId], ['other', otherUserId]] as const) {
      const [channel] = await db.insert(schema.channels).values({ teamId: owner, userId: owner, type: 'slack', name: `${tag}-${key}`, secret: 'unused', hint: 'unused' }).returning()
      channelIds[key] = channel!.id
    }
  })

  afterEach(() => {
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', 'test-key-never-sent-anywhere')
    vi.stubEnv('NUXT_AI_TRIAGE_RUN_CAP', '')
  })

  afterAll(async () => {
    vi.unstubAllEnvs()
    await db.delete(schema.teams).where(inArray(schema.teams.id, [userId, otherUserId].filter(Boolean)))
    await db.delete(schema.users).where(inArray(schema.users.id, [userId, otherUserId].filter(Boolean)))
    if (cveIds.length) await db.delete(schema.cves).where(inArray(schema.cves.id, cveIds))
  })

  interface Options {
    mode: AiTriage
    watchMode?: 'instant' | 'daily'
    digestHour?: number
    vector?: keyof typeof vectors
    kev?: boolean
    profile?: WatchProfile
    owner?: 'main' | 'other'
    links?: { key: 'a' | 'b' | 'other', conditions?: Condition[] }[]
  }

  // One CVE and one watch that only meets it, so scenarios never see each other's alerts.
  async function scenario(options: Options) {
    const word = `zztri${base.toString(36)}x${++counter}`
    const cveId = `CVE-2099-${base}${counter}`
    cveIds.push(cveId)
    const vector = vectors[options.vector ?? 'local']
    await db.insert(schema.cves).values({
      id: cveId,
      state: 'PUBLISHED',
      title: `Probe ${word}`,
      description: `A probe for ${word}`,
      publishedAt: new Date(),
      cvssScore: 7.8,
      cvssSeverity: 'HIGH',
      cvssVector: vector,
      cvssAv: options.vector === 'network' ? 'N' : 'L',
      cvssAc: 'L',
      cvssPr: 'L',
      cvssUi: 'N',
      cvssScope: 'U',
      kevAddedAt: options.kev ? new Date().toISOString().slice(0, 10) : null,
      haystack: word,
    })
    const owner = options.owner === 'other' ? otherUserId : userId
    const [watch] = await db.insert(schema.watches).values({
      teamId: owner,
      userId: owner,
      name: `${tag}-${counter}`,
      rules: [{ type: 'keyword', value: word }],
      filters: defaultFilters,
      mode: options.watchMode ?? 'instant',
      digestHour: options.digestHour ?? 7,
      aiTriage: options.mode,
      profile: options.profile ?? {},
    }).returning()
    const links = options.links ?? (options.owner === 'other' ? [{ key: 'other' as const }] : [{ key: 'a' as const }, { key: 'b' as const }])
    await db.insert(schema.watchChannels).values(links.map(l => ({ watchId: watch!.id, channelId: channelIds[l.key], conditions: l.conditions ?? [], template: null })))
    return { cveId, watchId: watch!.id }
  }

  async function alertOf(watchId: string) {
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    return alert!
  }

  async function deliveredTo(alertId: string): Promise<string[]> {
    const rows = await db.select({ channelId: schema.deliveries.channelId }).from(schema.deliveries).where(eq(schema.deliveries.alertId, alertId))
    return rows.map(r => r.channelId).sort()
  }

  const bothChannels = () => [channelIds.a, channelIds.b].sort()

  // Hours no other watch uses, and not around now, so the app's own digest task never
  // touches what this test creates.
  async function quietHours(count: number): Promise<number[]> {
    const used = new Set((await db.selectDistinct({ hour: schema.watches.digestHour }).from(schema.watches)).map(r => r.hour))
    const now = new Date().getUTCHours()
    const free = Array.from({ length: 24 }, (_, h) => h).filter(h => !used.has(h) && Math.abs(h - now) > 1 && Math.abs(h - now) < 23)
    if (free.length < count) throw new Error('no free digest hour in this database')
    return free.slice(0, count)
  }

  const sender = () => vi.fn(async (_channel: typeof schema.channels.$inferSelect, _items: AlertItem[], _intro?: string): Promise<SendResult> => ({ ok: true, permanent: false }))

  it('label: sends at once and the verdict is added when the insight arrives', async () => {
    const s = await scenario({ mode: 'label', profile: { untrusted_shell_access: false } })
    expect(await createCveAlerts([s.cveId], 'cve')).toBe(1)
    const waiting = await alertOf(s.watchId)
    expect(waiting).toMatchObject({ triageStatus: 'pending', verdict: null, digest: false })
    expect(await deliveredTo(waiting.id)).toEqual(bothChannels())

    const { client, create } = fakeClient(localAnswer)
    expect(await runAlertTriage({ client, watchIds: [s.watchId] })).toMatchObject({ resolved: 1, failedOpen: 0, deferred: 0, modelCalls: 1 })
    expect(create).toHaveBeenCalledTimes(1)

    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({
      triageStatus: 'done',
      verdict: 'not_relevant',
      verdictRule: 'local_only',
      verdictFacts: ['untrusted_shell_access'],
      verdictReasonKey: 'verdict.reason.local_only',
      digest: false,
    })
    expect(done.verdictReason).toContain('local access')
    // Label mode never takes a delivery back or adds a second one.
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
    expect(alertOutcome({ triageStatus: done.triageStatus, digest: done.digest, digestSentAt: done.digestSentAt, deliveries: 2 })).toBe('sent')
  })

  it('suppress: holds the alert, then records a not relevant one and sends nothing', async () => {
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const waiting = await alertOf(s.watchId)
    expect(waiting).toMatchObject({ triageStatus: 'pending', verdict: null, digest: false })
    expect(await deliveredTo(waiting.id)).toEqual([])
    expect(alertOutcome({ triageStatus: 'pending', digest: false, digestSentAt: null, deliveries: 0 })).toBe('checking')

    const { client } = fakeClient(localAnswer)
    expect(await runAlertTriage({ client, watchIds: [s.watchId] })).toMatchObject({ resolved: 1, failedOpen: 0 })
    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({ triageStatus: 'done', verdict: 'not_relevant', digest: false })
    expect(await deliveredTo(done.id)).toEqual([])
    expect(alertOutcome({ triageStatus: done.triageStatus, digest: done.digest, digestSentAt: null, deliveries: 0 })).toBe('not_sent')
  })

  it('suppress: an alert that is relevant or unsure is delivered when the check ends', async () => {
    const s = await scenario({ mode: 'suppress', vector: 'network' })
    await createCveAlerts([s.cveId], 'cve')
    expect(await deliveredTo((await alertOf(s.watchId)).id)).toEqual([])

    const { client } = fakeClient(networkAnswer)
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const done = await alertOf(s.watchId)
    // An empty profile rules nothing out.
    expect(done).toMatchObject({ triageStatus: 'done', verdict: 'unsure', verdictRule: 'no_rule' })
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
  })

  it('downgrade: a not relevant alert waits for the digest and goes out with its verdict', async () => {
    const [hour] = await quietHours(1) as [number]
    const s = await scenario({ mode: 'downgrade', digestHour: hour, profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const waiting = await alertOf(s.watchId)
    expect(waiting).toMatchObject({ triageStatus: 'pending', digest: false })
    expect(await deliveredTo(waiting.id)).toEqual([])

    const { client } = fakeClient(localAnswer)
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const held = await alertOf(s.watchId)
    expect(held).toMatchObject({ triageStatus: 'done', verdict: 'not_relevant', digest: true, digestSentAt: null })
    expect(await deliveredTo(held.id)).toEqual([])
    expect(alertOutcome({ triageStatus: held.triageStatus, digest: true, digestSentAt: null, deliveries: 0 })).toBe('digest')

    const send = sender()
    await processDigests(new Date(Date.UTC(2031, 1, 3, hour, 5)), send, { client })
    expect(send).toHaveBeenCalledTimes(2)
    const items = send.mock.calls.map(([, sent]) => sent).flat()
    expect(items).toHaveLength(2)
    expect(items[0]).toMatchObject({ id: s.cveId, verdict: { value: 'not_relevant', rule: 'local_only' }, insight: { aiGenerated: true } })
    expect((await alertOf(s.watchId)).digestSentAt).not.toBeNull()
  })

  it('downgrade: an unsure alert is not held back', async () => {
    const s = await scenario({ mode: 'downgrade', vector: 'network' })
    await createCveAlerts([s.cveId], 'cve')
    const { client } = fakeClient(networkAnswer)
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({ verdict: 'unsure', digest: false })
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
  })

  it('delivers an alert that waited too long, without a verdict and without asking the model', async () => {
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const waiting = await alertOf(s.watchId)
    await db.update(schema.alerts).set({ createdAt: new Date(Date.now() - 11 * 60_000) }).where(eq(schema.alerts.id, waiting.id))

    const { client, create } = fakeClient(localAnswer)
    expect(await runAlertTriage({ client, watchIds: [s.watchId] })).toMatchObject({ resolved: 0, failedOpen: 1, modelCalls: 0 })
    expect(create).not.toHaveBeenCalled()
    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({ triageStatus: 'timed_out', verdict: null })
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
  })

  it('delivers when the model call fails: no insight is an unsure verdict, never a held alert', async () => {
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const { client } = fakeClient(new Error('the model is down'))
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({ triageStatus: 'done', verdict: 'unsure', verdictRule: 'no_insight' })
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
  })

  it('holds nothing while the model is off: the alert is final and delivered', async () => {
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', '')
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const alert = await alertOf(s.watchId)
    expect(alert).toMatchObject({ triageStatus: 'done', verdict: 'unsure', verdictRule: 'no_insight' })
    expect(await deliveredTo(alert.id)).toEqual(bothChannels())
  })

  it('never holds an alert for a known exploited CVE', async () => {
    const s = await scenario({ mode: 'suppress', kev: true, profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    const alert = await alertOf(s.watchId)
    expect(alert).toMatchObject({ triageStatus: 'done', verdict: 'relevant', verdictRule: 'always_deliver_kev' })
    expect(await deliveredTo(alert.id)).toEqual(bothChannels())
  })

  it('uses an insight that is already stored when the alert is created', async () => {
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    const { client, create } = fakeClient(localAnswer)
    await ensureInsight(s.cveId, { client })
    await createCveAlerts([s.cveId], 'cve')
    const alert = await alertOf(s.watchId)
    expect(alert).toMatchObject({ triageStatus: 'done', verdict: 'not_relevant' })
    expect(await deliveredTo(alert.id)).toEqual([])
    expect(create).toHaveBeenCalledTimes(1)
  })

  it('lets two runs meet on one alert and delivers it once', async () => {
    const s = await scenario({ mode: 'suppress', vector: 'network' })
    await createCveAlerts([s.cveId], 'cve')
    const { client } = fakeClient(networkAnswer)
    const [first, second] = await Promise.all([
      runAlertTriage({ client, force: true, watchIds: [s.watchId] }),
      runAlertTriage({ client, force: true, watchIds: [s.watchId] }),
    ])
    expect(first.resolved + second.resolved).toBe(1)
    expect(await deliveredTo((await alertOf(s.watchId)).id)).toEqual(bothChannels())
  })

  it('delivers an alert whose watch switched the check off while it waited', async () => {
    const s = await scenario({ mode: 'suppress', profile: { untrusted_shell_access: false } })
    await createCveAlerts([s.cveId], 'cve')
    await db.update(schema.watches).set({ aiTriage: 'off' }).where(eq(schema.watches.id, s.watchId))
    const { client, create } = fakeClient(localAnswer)
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const done = await alertOf(s.watchId)
    expect(done).toMatchObject({ triageStatus: 'none', verdict: null })
    expect(await deliveredTo(done.id)).toEqual(bothChannels())
    expect(create).not.toHaveBeenCalled()
  })

  it('sends nothing to an account that was suspended while its alert waited', async () => {
    const s = await scenario({ mode: 'suppress', vector: 'network', owner: 'other' })
    await createCveAlerts([s.cveId], 'cve')
    await db.update(schema.users).set({ suspendedAt: new Date() }).where(eq(schema.users.id, otherUserId))
    try {
      const { client } = fakeClient(networkAnswer)
      await runAlertTriage({ client, watchIds: [s.watchId] })
      const done = await alertOf(s.watchId)
      expect(done.triageStatus).not.toBe('pending')
      expect(await deliveredTo(done.id)).toEqual([])
    }
    finally {
      await db.update(schema.users).set({ suspendedAt: null }).where(eq(schema.users.id, otherUserId))
    }
  })

  it('asks the model for at most the run cap and leaves the rest for the next run', async () => {
    vi.stubEnv('NUXT_AI_TRIAGE_RUN_CAP', '1')
    const first = await scenario({ mode: 'suppress', vector: 'network' })
    const second = await scenario({ mode: 'suppress', vector: 'network' })
    await createCveAlerts([first.cveId, second.cveId], 'cve')
    const watchIds = [first.watchId, second.watchId]
    const { client, create } = fakeClient(networkAnswer)

    expect(await runAlertTriage({ client, watchIds })).toMatchObject({ resolved: 1, deferred: 1, modelCalls: 1 })
    expect(create).toHaveBeenCalledTimes(1)
    const states = [(await alertOf(first.watchId)).triageStatus, (await alertOf(second.watchId)).triageStatus].sort()
    expect(states).toEqual(['done', 'pending'])

    vi.stubEnv('NUXT_AI_TRIAGE_RUN_CAP', '')
    expect(await runAlertTriage({ client, watchIds })).toMatchObject({ resolved: 1, deferred: 0, modelCalls: 1 })
    expect((await alertOf(first.watchId)).triageStatus).toBe('done')
    expect((await alertOf(second.watchId)).triageStatus).toBe('done')
  })

  it('shows the verdict to the channel routes when the check ends', async () => {
    const s = await scenario({
      mode: 'suppress',
      vector: 'network',
      links: [{ key: 'a', conditions: [{ field: 'verdict', op: 'eq', value: 'relevant' }] }, { key: 'b' }],
    })
    await createCveAlerts([s.cveId], 'cve')
    const { client } = fakeClient(networkAnswer)
    await runAlertTriage({ client, watchIds: [s.watchId] })
    const done = await alertOf(s.watchId)
    // The verdict is unsure, so the channel that wants only relevant alerts is skipped.
    expect(done.verdict).toBe('unsure')
    expect(await deliveredTo(done.id)).toEqual([channelIds.b])
  })

  it('triages a daily watch before its digest: not relevant leaves the digest, the rest stays with its verdict', async () => {
    const [hour, otherHour] = await quietHours(2) as [number, number]
    const dropped = await scenario({ mode: 'suppress', watchMode: 'daily', digestHour: hour, profile: { untrusted_shell_access: false } })
    const kept = await scenario({ mode: 'downgrade', watchMode: 'daily', digestHour: otherHour, vector: 'network' })
    await createCveAlerts([dropped.cveId, kept.cveId], 'cve')
    expect(await alertOf(dropped.watchId)).toMatchObject({ triageStatus: 'pending', digest: true })

    const { client } = fakeClient(localAnswer)
    const send = sender()
    await processDigests(new Date(Date.UTC(2031, 1, 4, hour, 5)), send, { client })
    // The suppressed alert left the digest, so there is nothing to send.
    expect(send).not.toHaveBeenCalled()
    expect(await alertOf(dropped.watchId)).toMatchObject({ triageStatus: 'done', verdict: 'not_relevant', digest: false, digestSentAt: null })

    const network = fakeClient(networkAnswer)
    await processDigests(new Date(Date.UTC(2031, 1, 4, otherHour, 5)), send, { client: network.client })
    expect(send).toHaveBeenCalledTimes(2)
    const items = send.mock.calls.map(([, sent]) => sent).flat()
    expect(items[0]).toMatchObject({ id: kept.cveId, verdict: { value: 'unsure' } })
    expect(await alertOf(kept.watchId)).toMatchObject({ triageStatus: 'done', verdict: 'unsure' })
  })
})
