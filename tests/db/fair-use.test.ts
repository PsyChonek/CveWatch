import { and, eq } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { defaultLimits } from '../../shared/entitlements'
import type { Limits } from '../../shared/entitlements'
import { schema, useDb } from '../../server/utils/db'
import { consumeFairUse, usageSnapshot } from '../../server/utils/fair-use'

// Talks to the database directly, like tests/db/dispatch.test.ts:
//   NUXT_DATABASE_URL=postgres://... pnpm test:db
// Everything hangs off two throwaway users, each with a team of their own, and goes away
// with them. Fair use is counted per team, so the counters are the teams'.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const tag = `zzusage${Date.now().toString(36)}`
const limits: Limits = { ...defaultLimits.free, burstPerMinute: 1000, readsPerDay: 3, heavyPerDay: 2, writesPerDay: 1, activeTokens: 5 }
const day = new Date('2031-03-04T10:00:00Z')

run('fair-use counters', () => {
  const db = useDb()
  let a: string
  let b: string

  beforeAll(async () => {
    const users = await db.insert(schema.users).values([
      { provider: 'test', providerId: `${tag}-a`, name: `${tag}-a` },
      { provider: 'test', providerId: `${tag}-b`, name: `${tag}-b` },
    ]).returning()
    a = users.find(u => u.name.endsWith('-a'))!.id
    b = users.find(u => u.name.endsWith('-b'))!.id
    await db.insert(schema.teams).values([{ id: a, name: `${tag}-a`, ownerId: a }, { id: b, name: `${tag}-b`, ownerId: b }])
  })

  afterAll(async () => {
    for (const id of [a, b]) if (id) await db.delete(schema.teams).where(eq(schema.teams.id, id))
    for (const id of [a, b]) if (id) await db.delete(schema.users).where(eq(schema.users.id, id))
  })

  const stored = async (teamId: string, metric: string, at = day) => {
    const [row] = await db.select({ n: schema.teamApiUsage.requests }).from(schema.teamApiUsage)
      .where(and(eq(schema.teamApiUsage.teamId, teamId), eq(schema.teamApiUsage.metric, metric), eq(schema.teamApiUsage.day, at.toISOString().slice(0, 10))))
    return row?.n ?? 0
  }

  it('counts calls up to the daily limit and then refuses them without counting', async () => {
    const results = []
    for (let i = 0; i < 5; i++) results.push(await consumeFairUse({ teamId: a, plan: 'free' }, 'reads', { now: day, limits }))
    expect(results.map(r => r.allowed)).toEqual([true, true, true, false, false])
    expect(results.map(r => r.remaining)).toEqual([2, 1, 0, 0, 0])
    expect(results[3]).toMatchObject({ resource: 'reads', limit: 3 })
    expect(await stored(a, 'reads')).toBe(3)
  })

  it('keeps the classes apart', async () => {
    const heavy = await consumeFairUse({ teamId: a, plan: 'free' }, 'heavy', { now: day, limits })
    expect(heavy).toMatchObject({ allowed: true, resource: 'heavy', limit: 2, remaining: 1 })
    expect(await consumeFairUse({ teamId: a, plan: 'free' }, 'writes', { now: day, limits })).toMatchObject({ allowed: true, remaining: 0 })
    expect(await consumeFairUse({ teamId: a, plan: 'free' }, 'writes', { now: day, limits })).toMatchObject({ allowed: false, resource: 'writes' })
  })

  it('never counts one team against another', async () => {
    expect(await stored(b, 'reads')).toBe(0)
    expect(await consumeFairUse({ teamId: b, plan: 'free' }, 'reads', { now: day, limits })).toMatchObject({ allowed: true, remaining: 2 })
    expect(await stored(a, 'reads')).toBe(3)
    expect(await stored(b, 'reads')).toBe(1)
  })

  it('does not let concurrent calls pass the limit together', async () => {
    const calls = await Promise.all(Array.from({ length: 20 }, () => consumeFairUse({ teamId: b, plan: 'free' }, 'heavy', { now: day, limits })))
    expect(calls.filter(r => r.allowed)).toHaveLength(2)
    expect(await stored(b, 'heavy')).toBe(2)
  })

  it('resets at the next UTC day', async () => {
    const next = new Date('2031-03-05T00:00:01Z')
    expect(await consumeFairUse({ teamId: a, plan: 'free' }, 'reads', { now: next, limits })).toMatchObject({ allowed: true, remaining: 2 })
    expect(await stored(a, 'reads', next)).toBe(1)
    expect(await stored(a, 'reads')).toBe(3)
  })

  it('reports the seconds to 00:00 UTC for a daily limit', async () => {
    const late = new Date('2031-03-06T23:00:00Z')
    const result = await consumeFairUse({ teamId: a, plan: 'free' }, 'reads', { now: late, limits })
    expect(result.resetSeconds).toBe(3600)
    expect(result.resetAt).toBe('2031-03-07T00:00:00.000Z')
  })

  it('counts meta calls only in the burst bucket', async () => {
    for (let i = 0; i < 5; i++) expect((await consumeFairUse({ teamId: b, plan: 'free' }, 'meta', { now: day, limits })).allowed).toBe(true)
    expect(await stored(b, 'meta')).toBe(0)
  })

  it('refuses on the burst bucket first, without touching the daily counter', async () => {
    const tight = { ...limits, burstPerMinute: 2, writesPerDay: 10 }
    const at = new Date('2031-04-01T00:00:00Z')
    const results = []
    for (let i = 0; i < 4; i++) results.push(await consumeFairUse({ teamId: b, plan: 'free' }, 'writes', { now: at, limits: tight }))
    expect(results.map(r => r.allowed)).toEqual([true, true, false, false])
    expect(results[2]).toMatchObject({ resource: 'burst', limit: 2, remaining: 0 })
    expect(await stored(b, 'writes', at)).toBe(2)
  })

  it('treats a limit of 0 as closed', async () => {
    const result = await consumeFairUse({ teamId: a, plan: 'free' }, 'heavy', { now: new Date('2031-05-01T00:00:00Z'), limits: { ...limits, heavyPerDay: 0 } })
    expect(result).toMatchObject({ allowed: false, resource: 'heavy', limit: 0 })
    expect(await stored(a, 'heavy', new Date('2031-05-01T00:00:00Z'))).toBe(0)
  })

  it('shows today\'s counts per class in the snapshot', async () => {
    const snapshot = await usageSnapshot(a, 'free', { now: day, limits })
    expect(snapshot.usage).toEqual({ reads: 3, heavy: 1, writes: 1 })
    expect(snapshot.limits).toEqual(limits)
    expect(snapshot.resetsAt).toBe('2031-03-05T00:00:00.000Z')
    expect((await usageSnapshot(b, 'free', { now: new Date('2031-06-01T00:00:00Z'), limits })).usage).toEqual({ reads: 0, heavy: 0, writes: 0 })
  })

  it('leaves the request counter of the admin page alone', async () => {
    await db.insert(schema.userApiUsage).values({ day: '2031-03-04', userId: a, requests: 7, errors: 2 })
    const [row] = await db.select({ n: schema.userApiUsage.requests }).from(schema.userApiUsage)
      .where(and(eq(schema.userApiUsage.userId, a), eq(schema.userApiUsage.metric, 'requests'), eq(schema.userApiUsage.day, '2031-03-04')))
    expect(row?.n).toBe(7)
    expect(await stored(a, 'reads')).toBe(3)
  })
})
