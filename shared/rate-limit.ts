// Pure parts of the per-user fair-use limits, so they are unit tested without a server.

const minuteMs = 60000
const dayMs = 86400000

// UTC day as YYYY-MM-DD, the key of the daily counters.
export function utcDay(now: Date): string {
  return now.toISOString().slice(0, 10)
}

// Counters reset at 00:00 UTC.
export function nextUtcMidnight(now: Date): Date {
  return new Date(Math.floor(now.getTime() / dayMs) * dayMs + dayMs)
}

export function secondsUntil(target: Date, now: Date): number {
  return Math.max(1, Math.ceil((target.getTime() - now.getTime()) / 1000))
}

export interface BurstResult {
  allowed: boolean
  limit: number
  // Whole calls left in the bucket after this one.
  remaining: number
  // Seconds until a denied call can succeed; until the next call is possible when allowed and empty.
  resetSeconds: number
}

interface Bucket {
  tokens: number
  at: number
}

// Token bucket per key (a user id): holds `capacity` calls and refills evenly over a
// minute, so a client can burst up to the capacity and then settle at capacity per
// minute. State is in memory: the app runs as one container, and a restart only gives
// everyone a full bucket again. The capacity is read on every call, so a plan change
// applies at once.
export class BurstLimiter {
  private buckets = new Map<string, Bucket>()

  take(key: string, capacity: number, now: number = Date.now()): BurstResult {
    if (capacity <= 0) return { allowed: false, limit: 0, remaining: 0, resetSeconds: 60 }
    const rate = capacity / minuteMs
    const bucket = this.buckets.get(key)
    const tokens = bucket ? Math.min(capacity, bucket.tokens + (now - bucket.at) * rate) : capacity
    if (tokens < 1) {
      this.buckets.set(key, { tokens, at: now })
      return { allowed: false, limit: capacity, remaining: 0, resetSeconds: Math.max(1, Math.ceil((1 - tokens) / rate / 1000)) }
    }
    const left = tokens - 1
    this.buckets.set(key, { tokens: left, at: now })
    this.sweep(now)
    return { allowed: true, limit: capacity, remaining: Math.floor(left), resetSeconds: left >= 1 ? 0 : Math.max(1, Math.ceil((1 - left) / rate / 1000)) }
  }

  // A bucket idle for a minute is full again, so it carries no information.
  private sweep(now: number) {
    if (this.buckets.size < 1000) return
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.at >= minuteMs) this.buckets.delete(key)
    }
  }

  get size(): number {
    return this.buckets.size
  }
}
