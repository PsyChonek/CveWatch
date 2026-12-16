import { describe, expect, it } from 'vitest'
import { BurstLimiter, nextUtcMidnight, secondsUntil, utcDay } from '../../shared/rate-limit'

describe('BurstLimiter', () => {
  it('lets a full bucket through and then refuses', () => {
    const limiter = new BurstLimiter()
    const t0 = 1_000_000
    const results = Array.from({ length: 6 }, () => limiter.take('u', 5, t0))
    expect(results.map(r => r.allowed)).toEqual([true, true, true, true, true, false])
    expect(results.map(r => r.remaining)).toEqual([4, 3, 2, 1, 0, 0])
    expect(results[5]!.limit).toBe(5)
  })

  it('refills evenly over a minute', () => {
    const limiter = new BurstLimiter()
    const t0 = 5_000_000
    for (let i = 0; i < 60; i++) limiter.take('u', 60, t0)
    expect(limiter.take('u', 60, t0).allowed).toBe(false)
    // 60 per minute is one call a second.
    expect(limiter.take('u', 60, t0 + 999).allowed).toBe(false)
    expect(limiter.take('u', 60, t0 + 1000).allowed).toBe(true)
    expect(limiter.take('u', 60, t0 + 1000).allowed).toBe(false)
    expect(limiter.take('u', 60, t0 + 31000).remaining).toBe(29)
  })

  it('never holds more than the capacity, however long the client waited', () => {
    const limiter = new BurstLimiter()
    limiter.take('u', 10, 0)
    const result = limiter.take('u', 10, 10 * 3600 * 1000)
    expect(result.remaining).toBe(9)
  })

  it('says how long to wait when it refuses', () => {
    const limiter = new BurstLimiter()
    for (let i = 0; i < 60; i++) limiter.take('u', 60, 0)
    const denied = limiter.take('u', 60, 0)
    expect(denied.allowed).toBe(false)
    expect(denied.resetSeconds).toBe(1)
    const slow = new BurstLimiter()
    for (let i = 0; i < 2; i++) slow.take('u', 2, 0)
    // 2 per minute is one call every 30 seconds.
    expect(slow.take('u', 2, 0).resetSeconds).toBe(30)
  })

  it('keeps users apart', () => {
    const limiter = new BurstLimiter()
    for (let i = 0; i < 3; i++) limiter.take('a', 3, 0)
    expect(limiter.take('a', 3, 0).allowed).toBe(false)
    expect(limiter.take('b', 3, 0).allowed).toBe(true)
  })

  it('applies a new capacity at once (plan change)', () => {
    const limiter = new BurstLimiter()
    for (let i = 0; i < 60; i++) limiter.take('u', 60, 0)
    expect(limiter.take('u', 60, 0).allowed).toBe(false)
    // Supporter: 300 a minute, so after 12 seconds 60 tokens are back (300 / 60 s = 5 a second).
    expect(limiter.take('u', 300, 12000).allowed).toBe(true)
    // Going back down never leaves more tokens than the smaller capacity.
    expect(limiter.take('u', 5, 12000 + 3600_000).remaining).toBe(4)
  })

  it('refuses everything at capacity 0', () => {
    const limiter = new BurstLimiter()
    expect(limiter.take('u', 0, 0).allowed).toBe(false)
  })

  it('drops idle buckets so memory stays bounded', () => {
    const limiter = new BurstLimiter()
    for (let i = 0; i < 1200; i++) limiter.take(`user-${i}`, 60, 0)
    expect(limiter.size).toBe(1200)
    limiter.take('late', 60, 120_000)
    expect(limiter.size).toBeLessThan(5)
  })
})

describe('daily windows', () => {
  it('keys counters by UTC day', () => {
    expect(utcDay(new Date('2026-12-16T23:59:59Z'))).toBe('2026-12-16')
    expect(utcDay(new Date('2026-12-17T00:00:00Z'))).toBe('2026-12-17')
  })

  it('resets at the next 00:00 UTC', () => {
    expect(nextUtcMidnight(new Date('2026-12-16T13:30:00Z')).toISOString()).toBe('2026-12-17T00:00:00.000Z')
    expect(nextUtcMidnight(new Date('2026-12-16T00:00:00Z')).toISOString()).toBe('2026-12-17T00:00:00.000Z')
  })

  it('counts whole seconds to a reset, at least one', () => {
    const now = new Date('2026-12-16T23:00:00Z')
    expect(secondsUntil(nextUtcMidnight(now), now)).toBe(3600)
    expect(secondsUntil(new Date(now.getTime() + 100), now)).toBe(1)
    expect(secondsUntil(now, now)).toBe(1)
  })
})
