import { eq, inArray } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import type { Condition } from '../../shared/conditions'
import { defaultFilters } from '../../shared/types'
import { localParts } from '../../shared/schedule'
import type { WatchMode } from '../../shared/schedule'
import type { CheckinData } from '../../shared/checkin'
import { createCveAlerts, createEpssAlerts, createReleaseAlerts, processDigests, processHeartbeats } from '../../server/utils/dispatch'
import type { AlertItem, SendResult } from '../../server/utils/channels'
import { schema, useDb } from '../../server/utils/db'

// Talks to the database directly, so it needs the same URL the app uses:
//   NUXT_DATABASE_URL=postgres://... pnpm test:db
// Nothing is sent: deliveries are only counted, and digests go to a stand-in sender.
// Everything it creates hangs off one throwaway user and is removed with that user.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const tag = `zzroute${Date.now().toString(36)}`
const cveId = `CVE-2099-${Date.now() % 100000}`
// Published long before the 30-day window, so only an EPSS rise can alert on it.
const oldCveId = `CVE-2098-${Date.now() % 100000}`
const riseCveId = `CVE-2097-${Date.now() % 100000}`
const firstCveId = `CVE-2096-${Date.now() % 100000}`
const groupCveId = `CVE-2095-${Date.now() % 100000}`
// Published five days ago: inside the new-CVE window, past the two days that read as new.
const updatedCveId = `CVE-2094-${Date.now() % 100000}`

const critical: Condition = { field: 'severity', op: 'gte', value: 'critical' }
const localOnly: Condition = { field: 'attackVector', op: 'eq', value: 'local' }
const onlyCves: Condition = { field: 'kind', op: 'eq', value: 'cve' }

run('channel routes and digests', () => {
  const db = useDb()
  let userId: string
  const channelIds: Record<'a' | 'b' | 'c', string> = { a: '', b: '', c: '' }
  const watchIds: string[] = []
  let releaseId: string

  beforeAll(async () => {
    // New watches default to the label mode: with no key the check has nothing to wait for,
    // and a test here must never reach the model.
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', '')
    const [user] = await db.insert(schema.users).values({ provider: 'test', providerId: tag, name: tag }).returning()
    userId = user!.id
    // A team of its own with the user's id, like the migration gives existing users.
    await db.insert(schema.teams).values({ id: userId, name: tag, ownerId: userId })
    for (const key of ['a', 'b', 'c'] as const) {
      const [channel] = await db.insert(schema.channels).values({ teamId: userId, userId, type: 'slack', name: `${tag}-${key}`, secret: 'unused', hint: 'unused' }).returning()
      channelIds[key] = channel!.id
    }
    await db.insert(schema.cves).values({
      id: cveId,
      state: 'PUBLISHED',
      title: `Probe ${tag}`,
      description: `A probe for ${tag}`,
      publishedAt: new Date(),
      cvssScore: 9.8,
      cvssSeverity: 'CRITICAL',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cvssAv: 'N',
      cvssAc: 'L',
      cvssPr: 'N',
      cvssUi: 'N',
      cvssScope: 'U',
      haystack: tag,
    })
    const [release] = await db.insert(schema.releases).values({ repo: `${tag}/app`, tag: 'v1.0.0', title: 'v1.0.0', url: 'https://example.com', publishedAt: new Date() }).returning()
    releaseId = release!.id
  })

  afterAll(async () => {
    vi.unstubAllEnvs()
    if (userId) await db.delete(schema.teams).where(eq(schema.teams.id, userId))
    if (userId) await db.delete(schema.users).where(eq(schema.users.id, userId))
    await db.delete(schema.cves).where(eq(schema.cves.id, cveId))
    await db.delete(schema.cves).where(inArray(schema.cves.id, [oldCveId, riseCveId, firstCveId, groupCveId, updatedCveId]))
    if (releaseId) await db.delete(schema.releases).where(eq(schema.releases.id, releaseId))
  })

  async function makeWatch(mode: WatchMode, digestHour: number, links: { key: 'a' | 'b' | 'c', conditions?: Condition[], template?: string }[], rule: { type: 'keyword', value: string } | { type: 'repo', value: string } = { type: 'keyword', value: tag }, schedule: { digestDay?: number, digestTimeZone?: string } = {}) {
    const [watch] = await db.insert(schema.watches).values({ teamId: userId, userId, name: `${tag}-${mode}`, rules: [rule], filters: defaultFilters, mode, digestHour, ...schedule }).returning()
    watchIds.push(watch!.id)
    await db.insert(schema.watchChannels).values(links.map(l => ({ watchId: watch!.id, channelId: channelIds[l.key], conditions: l.conditions ?? [], template: l.template ?? null })))
    return watch!.id
  }

  async function deliveredChannels(watchId: string): Promise<string[]> {
    const rows = await db.select({ channelId: schema.deliveries.channelId }).from(schema.deliveries)
      .innerJoin(schema.alerts, eq(schema.alerts.id, schema.deliveries.alertId))
      .where(eq(schema.alerts.watchId, watchId))
    return rows.map(r => r.channelId).sort()
  }

  // Hours no other watch in this database uses, and not the current one, so the app's own
  // digest task never touches what this test creates and this test never takes someone
  // else's digest for the stand-in sender. UTC hours, counted from each watch's own time
  // zone in January 2031, when the tests run.
  async function freeHours(): Promise<number[]> {
    const zones = await db.selectDistinct({ hour: schema.watches.digestHour, zone: schema.watches.digestTimeZone }).from(schema.watches)
    const used = new Set(Array.from({ length: 24 }, (_, h) => h)
      .filter(h => zones.some(z => localParts(new Date(Date.UTC(2031, 0, 6, h, 30)), z.zone).hour === z.hour)))
    const now = new Date().getUTCHours()
    return Array.from({ length: 24 }, (_, h) => h).filter(h => !used.has(h) && Math.abs(h - now) > 1 && Math.abs(h - now) < 23)
  }

  async function quietHours(count: number): Promise<number[]> {
    const free = await freeHours()
    if (free.length < count) throw new Error('no free digest hour in this database')
    return free.slice(0, count)
  }

  // A free UTC hour whose next hour is free too, for a watch in Prague (UTC+1 in January):
  // the test also runs the digest at the next hour, which must not touch another watch.
  async function quietPragueHour(): Promise<{ utcHour: number, local: number }> {
    const free = await freeHours()
    const utcHour = free.find(h => free.includes((h + 1) % 24))
    if (utcHour === undefined) throw new Error('no two free digest hours in a row in this database')
    return { utcHour, local: (utcHour + 1) % 24 }
  }

  const sender = () => vi.fn(async (_channel: typeof schema.channels.$inferSelect, _items: AlertItem[], _intro?: string): Promise<SendResult> => ({ ok: true, permanent: false }))

  it('creates deliveries only for channels whose route lets a CVE through', async () => {
    const watchId = await makeWatch('instant', 7, [
      { key: 'a', conditions: [critical] },
      { key: 'b', conditions: [localOnly] },
      { key: 'c' },
    ])
    expect(await createCveAlerts([cveId], 'cve')).toBeGreaterThanOrEqual(1)
    expect(await deliveredChannels(watchId)).toEqual([channelIds.a, channelIds.c].sort())
    const alerts = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alerts).toHaveLength(1)
    expect(alerts[0]!.event).toBe('new')
  })

  it('still records the alert when no route accepts it', async () => {
    const watchId = await makeWatch('instant', 7, [{ key: 'b', conditions: [localOnly] }])
    await createCveAlerts([cveId], 'kev')
    expect(await deliveredChannels(watchId)).toEqual([])
    const alerts = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alerts).toHaveLength(1)
    expect(alerts[0]!.event).toBe('kev')
  })

  it('calls an older CVE in the window that alerts on a record change updated', async () => {
    const updatedTag = `${tag}upd`
    await db.insert(schema.cves).values({ id: updatedCveId, state: 'PUBLISHED', title: `Updated ${updatedTag}`, description: updatedTag, publishedAt: new Date(Date.now() - 5 * 24 * 3600 * 1000), haystack: updatedTag })
    const watchId = await makeWatch('instant', 7, [{ key: 'c' }], { type: 'keyword', value: updatedTag })
    await createCveAlerts([updatedCveId], 'cve')
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert!.event).toBe('updated')
  })

  it('alerts a watch whose minimum EPSS an old CVE rose past, once', async () => {
    const epssTag = `${tag}epss`
    await db.insert(schema.cves).values({ id: oldCveId, state: 'PUBLISHED', title: `Old ${epssTag}`, description: epssTag, publishedAt: new Date('2019-03-01'), epss: 0.99, haystack: epssTag })
    const watchWith = async (minEpss: number | null) => {
      const [watch] = await db.insert(schema.watches).values({ teamId: userId, userId, name: `${epssTag}-${minEpss}`, rules: [{ type: 'keyword', value: epssTag }], filters: { ...defaultFilters, minEpss } }).returning()
      watchIds.push(watch!.id)
      await db.insert(schema.watchChannels).values({ watchId: watch!.id, channelId: channelIds.c })
      return watch!.id
    }
    const crossed = await watchWith(0.5)
    const noMinimum = await watchWith(null)
    const notReached = await watchWith(0.995)
    const alertsOf = (watchId: string) => db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))

    // Too old for a CVE alert from the record feeds.
    await createCveAlerts([oldCveId], 'cve')
    expect(await alertsOf(crossed)).toHaveLength(0)

    await createEpssAlerts([{ id: oldCveId, from: 0.05, to: 0.99 }])
    const [alert] = await alertsOf(crossed)
    expect(alert).toMatchObject({ kind: 'cve', cveId: oldCveId, event: 'epss' })
    expect(alert!.matchedBy).toContain('EPSS 5.0% to 99.0%')
    expect(await deliveredChannels(crossed)).toEqual([channelIds.c])
    expect(await alertsOf(noMinimum)).toHaveLength(0)
    expect(await alertsOf(notReached)).toHaveLength(0)

    // The next score file moves it again: still one alert.
    await createEpssAlerts([{ id: oldCveId, from: 0.4, to: 0.98 }])
    expect(await alertsOf(crossed)).toHaveLength(1)
  })

  it('delivers an alert a route held back once EPSS rises past the route minimum', async () => {
    const riseTag = `${tag}rise`
    await db.insert(schema.cves).values({ id: riseCveId, state: 'PUBLISHED', title: `Rise ${riseTag}`, description: riseTag, publishedAt: new Date(), epss: 0.05, haystack: riseTag })
    const watchId = await makeWatch('instant', 7, [
      { key: 'a', conditions: [{ field: 'epss', op: 'gte', value: 0.1 }] },
      { key: 'c' },
    ], { type: 'keyword', value: riseTag })
    await createCveAlerts([riseCveId], 'cve')
    expect(await deliveredChannels(watchId)).toEqual([channelIds.c])

    await db.update(schema.cves).set({ epss: 0.2 }).where(eq(schema.cves.id, riseCveId))
    await createEpssAlerts([{ id: riseCveId, from: 0.05, to: 0.2 }])
    expect(await deliveredChannels(watchId)).toEqual([channelIds.a, channelIds.c].sort())
    const alerts = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alerts).toHaveLength(1)
    // The original reason stays; the rise is added to it.
    expect(alerts[0]!.matchedBy).toBe(`keyword "${riseTag}"; then EPSS 5.0% to 20.0%`)
    // The alert stays new; only the delivery the rise opened says EPSS rise.
    expect(alerts[0]!.event).toBe('new')
    const events = await db.select({ channelId: schema.deliveries.channelId, event: schema.deliveries.event }).from(schema.deliveries).where(eq(schema.deliveries.alertId, alerts[0]!.id))
    expect(Object.fromEntries(events.map(e => [e.channelId, e.event]))).toEqual({ [channelIds.a]: 'epss', [channelIds.c]: null })

    // Moving again changes nothing: each channel has its delivery.
    await createEpssAlerts([{ id: riseCveId, from: 0.08, to: 0.3 }])
    expect(await deliveredChannels(watchId)).toEqual([channelIds.a, channelIds.c].sort())
  })

  it('holds a CVE without EPSS for a watch that waits, and alerts on its first score', async () => {
    const firstTag = `${tag}first`
    await db.insert(schema.cves).values({ id: firstCveId, state: 'PUBLISHED', title: `First ${firstTag}`, description: firstTag, publishedAt: new Date(), haystack: firstTag })
    const [watch] = await db.insert(schema.watches).values({ teamId: userId, userId, name: firstTag, rules: [{ type: 'keyword', value: firstTag }], filters: { ...defaultFilters, minEpss: 0.1, includeUnscoredEpss: false } }).returning()
    watchIds.push(watch!.id)
    await db.insert(schema.watchChannels).values({ watchId: watch!.id, channelId: channelIds.c })
    await createCveAlerts([firstCveId], 'cve')
    expect(await deliveredChannels(watch!.id)).toEqual([])

    await db.update(schema.cves).set({ epss: 0.4 }).where(eq(schema.cves.id, firstCveId))
    await createEpssAlerts([{ id: firstCveId, from: null, to: 0.4 }])
    expect(await deliveredChannels(watch!.id)).toEqual([channelIds.c])
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watch!.id))
    expect(alert!.matchedBy).toContain('first EPSS score 40.0%')
  })

  it('alerts a watch whose own "KEV or EPSS at least 10%" group an EPSS rise satisfies', async () => {
    const groupTag = `${tag}group`
    await db.insert(schema.cves).values({ id: groupCveId, state: 'PUBLISHED', title: `Group ${groupTag}`, description: groupTag, publishedAt: new Date(), epss: 0.02, haystack: groupTag })
    const filters = { ...defaultFilters, conditions: [{ field: 'kev' as const, op: 'eq' as const, value: true }, { field: 'epss' as const, op: 'gte' as const, value: 0.1 }], match: 'any' as const }
    const [watch] = await db.insert(schema.watches).values({ teamId: userId, userId, name: groupTag, rules: [{ type: 'keyword', value: groupTag }], filters }).returning()
    watchIds.push(watch!.id)
    await db.insert(schema.watchChannels).values({ watchId: watch!.id, channelId: channelIds.c })
    await createCveAlerts([groupCveId], 'cve')
    expect(await deliveredChannels(watch!.id)).toEqual([])

    await db.update(schema.cves).set({ epss: 0.3 }).where(eq(schema.cves.id, groupCveId))
    await createEpssAlerts([{ id: groupCveId, from: 0.02, to: 0.3 }])
    expect(await deliveredChannels(watch!.id)).toEqual([channelIds.c])
  })

  it('applies only the kind condition to a release', async () => {
    const watchId = await makeWatch('instant', 7, [
      { key: 'a', conditions: [critical] },
      { key: 'b', conditions: [onlyCves] },
      { key: 'c' },
    ], { type: 'repo', value: `${tag}/app` })
    expect(await createReleaseAlerts([releaseId])).toBeGreaterThanOrEqual(1)
    expect(await deliveredChannels(watchId)).toEqual([channelIds.a, channelIds.c].sort())
  })

  it('a route that no longer validates sends everything', async () => {
    const watchId = await makeWatch('instant', 7, [{ key: 'a' }, { key: 'b' }])
    await db.update(schema.watchChannels).set({ conditions: [{ field: 'removed', op: 'eq', value: 'x' }] as never })
      .where(eq(schema.watchChannels.watchId, watchId))
    await createCveAlerts([cveId], 'cve')
    expect(await deliveredChannels(watchId)).toEqual([channelIds.a, channelIds.b].sort())
  })

  it('filters a daily digest per channel and carries the template', async () => {
    const [hour] = await quietHours(1) as [number]
    const watchId = await makeWatch('daily', hour, [
      { key: 'a', conditions: [critical], template: '{{id}} {{score}}' },
      { key: 'b', conditions: [localOnly] },
      { key: 'c' },
    ])
    await createCveAlerts([cveId], 'cve')
    expect(await deliveredChannels(watchId)).toEqual([])
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert).toMatchObject({ digest: true, digestSentAt: null })

    // Channel defaults: c has one and the watch sets no text for it; a's own text wins.
    await db.update(schema.channels).set({ template: 'channel default {{id}}' }).where(inArray(schema.channels.id, [channelIds.a, channelIds.c]))
    const send = sender()
    try {
      await processDigests(new Date(Date.UTC(2031, 0, 5, hour, 5)), send)
    }
    finally {
      await db.update(schema.channels).set({ template: null }).where(inArray(schema.channels.id, [channelIds.a, channelIds.c]))
    }
    const sent = new Map(send.mock.calls.map(([channel, items]) => [channel.id, items]))
    expect([...sent.keys()].sort()).toEqual([channelIds.a, channelIds.c].sort())
    expect(sent.get(channelIds.a)![0]).toMatchObject({ id: cveId, template: '{{id}} {{score}}' })
    expect(sent.get(channelIds.c)![0]).toMatchObject({ id: cveId, template: 'channel default {{id}}' })
    const [after] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(after!.digestSentAt).not.toBeNull()
  })

  it('sends the digest alerts of an instant watch at its digest hour', async () => {
    const [hour, otherHour] = await quietHours(2) as [number, number]
    const watchId = await makeWatch('instant', hour, [{ key: 'a' }])
    // What a downgrade from instant to the digest (or a switch from daily to instant) leaves behind.
    await db.insert(schema.alerts).values({ watchId, kind: 'cve', subjectKey: cveId, cveId, matchedBy: 'test', digest: true })

    const send = sender()
    await processDigests(new Date(Date.UTC(2031, 0, 6, otherHour, 0)), send)
    expect(send).not.toHaveBeenCalled()

    await processDigests(new Date(Date.UTC(2031, 0, 6, hour, 0)), send)
    expect(send).toHaveBeenCalledTimes(1)
    expect(send.mock.calls[0]![2]).toContain('1 alert')
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert!.digestSentAt).not.toBeNull()

    // Nothing left: the next day it is not picked up again.
    await processDigests(new Date(Date.UTC(2031, 0, 7, hour, 0)), send)
    expect(send).toHaveBeenCalledTimes(1)
  })

  it('keeps the digest when every channel fails and sends it again at the next run', async () => {
    const [hour] = await quietHours(1) as [number]
    const watchId = await makeWatch('daily', hour, [{ key: 'a' }, { key: 'b' }])
    await createCveAlerts([cveId], 'cve')

    const failing = vi.fn(async (_channel: typeof schema.channels.$inferSelect, _items: AlertItem[], _intro?: string): Promise<SendResult> => ({ ok: false, permanent: false }))
    await processDigests(new Date(Date.UTC(2031, 0, 9, hour, 5)), failing)
    expect(failing).toHaveBeenCalledTimes(2)
    const [unsent] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(unsent!.digestSentAt).toBeNull()
    const [watchAfterFailure] = await db.select().from(schema.watches).where(eq(schema.watches.id, watchId))
    expect(watchAfterFailure!.lastDigestAt).toBeNull()

    const send = sender()
    await processDigests(new Date(Date.UTC(2031, 0, 9, hour, 20)), send)
    expect(send).toHaveBeenCalledTimes(2)
    const [sent] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(sent!.digestSentAt).not.toBeNull()
    const [watchAfter] = await db.select().from(schema.watches).where(eq(schema.watches.id, watchId))
    expect(watchAfter!.lastDigestAt).not.toBeNull()
  })

  it('counts a send that throws as a failure and keeps the digest', async () => {
    const [hour] = await quietHours(1) as [number]
    const watchId = await makeWatch('daily', hour, [{ key: 'a' }])
    await createCveAlerts([cveId], 'cve')
    const throwing = vi.fn(async (_channel: typeof schema.channels.$inferSelect, _items: AlertItem[], _intro?: string): Promise<SendResult> => {
      throw new Error('network down')
    })
    await processDigests(new Date(Date.UTC(2031, 0, 10, hour, 5)), throwing)
    expect(throwing).toHaveBeenCalledTimes(1)
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert!.digestSentAt).toBeNull()
  })

  it('marks the digest sent when some channels got it, so they do not get it twice', async () => {
    const [hour] = await quietHours(1) as [number]
    const watchId = await makeWatch('daily', hour, [{ key: 'a' }, { key: 'b' }])
    await createCveAlerts([cveId], 'cve')
    const half = vi.fn(async (channel: typeof schema.channels.$inferSelect, _items: AlertItem[], _intro?: string): Promise<SendResult> => ({ ok: channel.id === channelIds.a, permanent: false }))
    await processDigests(new Date(Date.UTC(2031, 0, 11, hour, 5)), half)
    expect(half).toHaveBeenCalledTimes(2)
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert!.digestSentAt).not.toBeNull()
  })

  it('sends a daily digest at the hour of the watch\'s time zone', async () => {
    const { utcHour, local } = await quietPragueHour()
    const watchId = await makeWatch('daily', local, [{ key: 'a' }], undefined, { digestTimeZone: 'Europe/Prague' })
    await createCveAlerts([cveId], 'cve')

    const send = sender()
    // The local hour read as UTC is an hour late in Prague: not now.
    await processDigests(new Date(Date.UTC(2031, 0, 13, local, 5)), send)
    expect(send).not.toHaveBeenCalled()
    await processDigests(new Date(Date.UTC(2031, 0, 13, utcHour, 5)), send)
    expect(send).toHaveBeenCalledTimes(1)
    expect(send.mock.calls[0]![2]).toContain('Daily digest')
    const [alert] = await db.select().from(schema.alerts).where(eq(schema.alerts.watchId, watchId))
    expect(alert!.digestSentAt).not.toBeNull()
  })

  it('sends a weekly digest only on its weekday, once', async () => {
    const { utcHour, local } = await quietPragueHour()
    const onDay = new Date(Date.UTC(2031, 0, 15, utcHour, 5))
    const { weekday } = localParts(onDay, 'Europe/Prague')
    const watchId = await makeWatch('weekly', local, [{ key: 'a' }], undefined, { digestDay: weekday, digestTimeZone: 'Europe/Prague' })
    await createCveAlerts([cveId], 'cve')
    expect(await deliveredChannels(watchId)).toEqual([])

    const send = sender()
    // The same hour a day earlier is the wrong weekday.
    await processDigests(new Date(onDay.getTime() - 24 * 3600_000), send)
    expect(send).not.toHaveBeenCalled()
    await processDigests(onDay, send)
    expect(send).toHaveBeenCalledTimes(1)
    expect(send.mock.calls[0]![2]).toContain('Weekly digest')
    // A later run in the same hour finds it done.
    await processDigests(new Date(onDay.getTime() + 15 * 60_000), send)
    expect(send).toHaveBeenCalledTimes(1)
  })

  it('sends the weekly check-in on the channel\'s weekday and hour in its zone', async () => {
    // Sunday 2031-01-12 13:20 UTC is 03:05 on Monday in Chatham (UTC+13:45 in its summer),
    // an hour hardly any other channel uses; the checks only count this channel anyway.
    const at = new Date(Date.UTC(2031, 0, 12, 13, 20))
    await db.update(schema.channels).set({ heartbeat: true, heartbeatDay: 1, heartbeatHour: 3, heartbeatTimeZone: 'Pacific/Chatham', lastHeartbeatAt: null })
      .where(eq(schema.channels.id, channelIds.b))
    const send = vi.fn(async (_channel: typeof schema.channels.$inferSelect, _data: CheckinData): Promise<SendResult> => ({ ok: true, permanent: false }))
    try {
      await processHeartbeats(new Date(at.getTime() - 3600_000), send)
      expect(send.mock.calls.filter(([c]) => c.id === channelIds.b)).toHaveLength(0)
      await processHeartbeats(at, send)
      const ours = send.mock.calls.filter(([c]) => c.id === channelIds.b)
      expect(ours).toHaveLength(1)
      // The week before the check-in, with this channel's own numbers.
      expect(ours[0]![1]).toMatchObject({ from: '2031-01-05', to: '2031-01-12', alerts: expect.any(Number), watches: expect.any(Number) })
      await processHeartbeats(new Date(at.getTime() + 15 * 60_000), send)
      expect(send.mock.calls.filter(([c]) => c.id === channelIds.b)).toHaveLength(1)
    }
    finally {
      await db.update(schema.channels).set({ heartbeat: false, lastHeartbeatAt: null }).where(eq(schema.channels.id, channelIds.b))
    }
  })

  it('leaves an instant watch without pending digest alerts alone', async () => {
    const [hour] = await quietHours(1) as [number]
    const watchId = await makeWatch('instant', hour, [{ key: 'a' }])
    const send = sender()
    await processDigests(new Date(Date.UTC(2031, 0, 8, hour, 0)), send)
    expect(send).not.toHaveBeenCalled()
    const [watch] = await db.select().from(schema.watches).where(eq(schema.watches.id, watchId))
    expect(watch!.lastDigestAt).toBeNull()
  })
})
