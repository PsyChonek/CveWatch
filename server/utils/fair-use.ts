import { and, eq, inArray, lt, sql } from 'drizzle-orm'
import { dailyLimit, usageClasses } from '../../shared/entitlements'
import type { CallClass, Limits, Plan, UsageClass } from '../../shared/entitlements'
import { BurstLimiter, nextUtcMidnight, secondsUntil, utcDay } from '../../shared/rate-limit'
import { useDb, schema } from './db'
import { limitsFor } from './entitlements'
import { errorMessage, logger } from './logger'

// Fair use of the API and MCP, counted per team (never per token or member, so more
// tokens or more accounts do not raise the limit; the limits are the plan of the team's
// owner) and only for bearer-token calls. Alert delivery never goes through
// here. The one entry point is consumeFairUse: /api/v1 handlers reach it through
// requireApi, MCP tool handlers call it directly.

const burst = new BurstLimiter()

export type Resource = 'burst' | UsageClass

export interface FairUseResult {
  allowed: boolean
  // The limit these numbers describe: the one that refused the call, otherwise the
  // daily class of the call (or the burst bucket for a call outside every class).
  resource: Resource
  limit: number
  remaining: number
  // Seconds until the limit refills or resets (00:00 UTC for the daily ones).
  resetSeconds: number
  // ISO time of that reset.
  resetAt: string
  plan: Plan
}

// What a client or an MCP tool error says when a limit refuses a call.
export interface FairUseDenied {
  code: 'rate_limited'
  resource: Resource
  limit: number
  window: 'minute' | 'day'
  resetAt: string
  retryAfterSeconds: number
  plan: Plan
  message: string
}

function resetAt(now: Date, seconds: number): string {
  return new Date(now.getTime() + seconds * 1000).toISOString()
}

const classNames: Record<UsageClass, string> = { reads: 'read', heavy: 'heavy (preview)', writes: 'write' }

export function deniedFrom(result: FairUseResult): FairUseDenied {
  const window = result.resource === 'burst' ? 'minute' : 'day'
  const what = result.resource === 'burst' ? 'The per-minute request limit' : `The daily limit for ${classNames[result.resource]} calls`
  const raise = result.plan === 'free' ? ' The supporter plan raises this limit.' : ''
  const when = result.resource === 'burst' ? `Try again in ${result.resetSeconds} seconds.` : `It resets at 00:00 UTC (${result.resetAt}).`
  return {
    code: 'rate_limited',
    resource: result.resource,
    limit: result.limit,
    window,
    resetAt: result.resetAt,
    retryAfterSeconds: result.resetSeconds,
    plan: result.plan,
    message: `${what} is ${result.limit} per ${window} and is used up. ${when}${raise}`,
  }
}

// Counts one call for the team and says whether it may go ahead. The burst bucket is
// checked first and costs nothing; then the daily counter of the call's class is
// incremented, but only while below the limit, in one statement, so concurrent calls
// cannot pass it together. A call refused by a daily limit does not count. If the
// counter cannot be written the call goes ahead: a broken quota table must not take
// the API down.
export async function consumeFairUse(
  team: { teamId: string, plan: Plan },
  cls: CallClass,
  // Tests pass their own clock and limits; callers leave both out.
  { now = new Date(), limits = limitsFor(team.plan) }: { now?: Date, limits?: Limits } = {},
): Promise<FairUseResult> {
  const bucket = burst.take(team.teamId, limits.burstPerMinute, now.getTime())
  const burstResult: FairUseResult = {
    allowed: bucket.allowed,
    resource: 'burst',
    limit: bucket.limit,
    remaining: bucket.remaining,
    resetSeconds: bucket.resetSeconds,
    resetAt: resetAt(now, bucket.resetSeconds),
    plan: team.plan,
  }
  if (!bucket.allowed || cls === 'meta') return burstResult

  const limit = dailyLimit(limits, cls)
  const nextReset = nextUtcMidnight(now)
  const daily = (allowed: boolean, remaining: number): FairUseResult => ({
    allowed,
    resource: cls,
    limit,
    remaining,
    resetSeconds: secondsUntil(nextReset, now),
    resetAt: nextReset.toISOString(),
    plan: team.plan,
  })
  if (limit <= 0) return daily(false, 0)
  try {
    const [row] = await useDb().insert(schema.teamApiUsage)
      .values({ day: utcDay(now), teamId: team.teamId, metric: cls, requests: 1 })
      .onConflictDoUpdate({
        target: [schema.teamApiUsage.day, schema.teamApiUsage.teamId, schema.teamApiUsage.metric],
        set: { requests: sql`${schema.teamApiUsage.requests} + 1` },
        setWhere: lt(schema.teamApiUsage.requests, limit),
      })
      .returning({ requests: schema.teamApiUsage.requests })
    return row ? daily(true, Math.max(0, limit - row.requests)) : daily(false, 0)
  }
  catch (err) {
    logger.warn('could not count an api call', { teamId: team.teamId, error: errorMessage(err) })
    return daily(true, limit)
  }
}

// The RateLimit-* headers for a response, as in the IETF draft: the limit, what is
// left of it and the seconds until it resets. RateLimit-Resource names which limit.
export function rateLimitHeaders(result: FairUseResult): Record<string, string> {
  const headers: Record<string, string> = {
    'ratelimit-limit': String(result.limit),
    'ratelimit-remaining': String(result.remaining),
    'ratelimit-reset': String(result.resetSeconds),
    'ratelimit-resource': result.resource,
  }
  if (!result.allowed) headers['retry-after'] = String(result.resetSeconds)
  return headers
}

export interface UsageSnapshot {
  plan: Plan
  limits: Limits
  // Counted calls today (UTC), per class.
  usage: Record<UsageClass, number>
  resetsAt: string
}

// Today's counted calls of the team against its plan's limits, for the team page and the
// usage endpoint. Never counts as a call of its own class.
export async function usageSnapshot(
  teamId: string,
  plan: Plan,
  { now = new Date(), limits = limitsFor(plan) }: { now?: Date, limits?: Limits } = {},
): Promise<UsageSnapshot> {
  const rows = await useDb().select({ metric: schema.teamApiUsage.metric, requests: schema.teamApiUsage.requests })
    .from(schema.teamApiUsage)
    .where(and(eq(schema.teamApiUsage.teamId, teamId), eq(schema.teamApiUsage.day, utcDay(now)), inArray(schema.teamApiUsage.metric, [...usageClasses])))
  const usage = { reads: 0, heavy: 0, writes: 0 }
  for (const row of rows) usage[row.metric as UsageClass] = row.requests
  return { plan, limits, usage, resetsAt: nextUtcMidnight(now).toISOString() }
}
