import { describe, expect, it } from 'vitest'
import { userPlan } from '../../server/database/schema'
import { dailyLimit, defaultLimits, isPlan, plans, resolveLimits, usageClasses } from '../../shared/entitlements'
import { deniedFrom, rateLimitHeaders } from '../../server/utils/fair-use'
import type { FairUseResult } from '../../server/utils/fair-use'

describe('entitlements', () => {
  it('has the limits of the roadmap table', () => {
    expect(defaultLimits.free).toEqual({
      burstPerMinute: 60, readsPerDay: 2000, heavyPerDay: 30, writesPerDay: 100, activeTokens: 5,
      watchesPerTeam: 50, channelsPerTeam: 20, membersPerTeam: 5, pendingInvites: 10, inventoryPerTeam: 300, ownedTeams: 1,
    })
    expect(defaultLimits.supporter).toEqual({
      burstPerMinute: 300, readsPerDay: 20000, heavyPerDay: 300, writesPerDay: 1000, activeTokens: 20,
      watchesPerTeam: 200, channelsPerTeam: 50, membersPerTeam: 25, pendingInvites: 50, inventoryPerTeam: 2000, ownedTeams: 5,
    })
  })

  it('gives the supporter plan more of everything', () => {
    for (const key of Object.keys(defaultLimits.free) as (keyof typeof defaultLimits.free)[]) {
      expect(defaultLimits.supporter[key], key).toBeGreaterThan(defaultLimits.free[key])
    }
  })

  it('matches the database enum and knows its plans', () => {
    expect([...userPlan.enumValues]).toEqual([...plans])
    expect(isPlan('free')).toBe(true)
    expect(isPlan('supporter')).toBe(true)
    expect(isPlan('enterprise')).toBe(false)
    expect(isPlan(undefined)).toBe(false)
  })

  it('applies overrides from the runtime config per plan', () => {
    const overrides = { free: { readsPerDay: 5000, activeTokens: 0 }, supporter: { heavyPerDay: 1 } }
    expect(resolveLimits('free', overrides)).toEqual({ ...defaultLimits.free, readsPerDay: 5000, activeTokens: 0 })
    expect(resolveLimits('supporter', overrides)).toEqual({ ...defaultLimits.supporter, heavyPerDay: 1 })
  })

  it('reads numbers that arrive as env strings', () => {
    expect(resolveLimits('free', { free: { writesPerDay: '250' } }).writesPerDay).toBe(250)
  })

  it('ignores overrides that are not whole numbers of at least zero', () => {
    const bad = { free: { readsPerDay: -1, heavyPerDay: 1.5, writesPerDay: 'many', burstPerMinute: '', activeTokens: null, unknown: 3 } }
    expect(resolveLimits('free', bad)).toEqual(defaultLimits.free)
    expect(resolveLimits('free', undefined)).toEqual(defaultLimits.free)
    expect(resolveLimits('free', 'nope')).toEqual(defaultLimits.free)
    expect(resolveLimits('free', { free: 'nope' })).toEqual(defaultLimits.free)
  })

  it('does not mutate the defaults', () => {
    resolveLimits('free', { free: { readsPerDay: 1 } })
    expect(defaultLimits.free.readsPerDay).toBe(2000)
  })

  it('maps each usage class to its daily limit', () => {
    const limits = defaultLimits.free
    expect(usageClasses.map(c => dailyLimit(limits, c))).toEqual([2000, 30, 100])
  })
})

const base: FairUseResult = { allowed: false, resource: 'heavy', limit: 30, remaining: 0, resetSeconds: 3600, resetAt: '2026-12-17T00:00:00.000Z', plan: 'free' }

describe('fair-use answers', () => {
  it('names the limit, the reset and the supporter plan on a free account', () => {
    const denied = deniedFrom(base)
    expect(denied).toMatchObject({ code: 'rate_limited', resource: 'heavy', limit: 30, window: 'day', resetAt: '2026-12-17T00:00:00.000Z', retryAfterSeconds: 3600, plan: 'free' })
    expect(denied.message).toContain('30 per day')
    expect(denied.message).toContain('00:00 UTC')
    expect(denied.message).toContain('supporter plan raises')
  })

  it('does not advertise the supporter plan to a supporter', () => {
    expect(deniedFrom({ ...base, plan: 'supporter' }).message).not.toContain('supporter plan')
  })

  it('describes the per-minute bucket by its wait', () => {
    const denied = deniedFrom({ ...base, resource: 'burst', limit: 60, resetSeconds: 12 })
    expect(denied.window).toBe('minute')
    expect(denied.message).toContain('12 seconds')
  })

  it('sends the RateLimit headers, and Retry-After only when refused', () => {
    expect(rateLimitHeaders(base)).toEqual({
      'ratelimit-limit': '30',
      'ratelimit-remaining': '0',
      'ratelimit-reset': '3600',
      'ratelimit-resource': 'heavy',
      'retry-after': '3600',
    })
    const ok = rateLimitHeaders({ ...base, allowed: true, remaining: 12 })
    expect(ok['ratelimit-remaining']).toBe('12')
    expect(ok['retry-after']).toBeUndefined()
  })
})
