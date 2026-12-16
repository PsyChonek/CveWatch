// What a user may do, by plan. One source for every tier-limited feature: handlers ask
// the server's entitlements(userId) and never hardcode a number. Billing is not built,
// so an admin sets the plan by hand.

export const plans = ['free', 'supporter'] as const
export type Plan = typeof plans[number]

export function isPlan(value: unknown): value is Plan {
  return typeof value === 'string' && (plans as readonly string[]).includes(value)
}

// What a counted API or MCP call is billed against. `meta` calls only use the burst
// bucket: reading your own usage must still work once a class is used up.
export const usageClasses = ['reads', 'heavy', 'writes'] as const
export type UsageClass = typeof usageClasses[number]
export type CallClass = UsageClass | 'meta'

export interface Limits {
  burstPerMinute: number
  readsPerDay: number
  heavyPerDay: number
  writesPerDay: number
  activeTokens: number
}

export const limitKeys = ['burstPerMinute', 'readsPerDay', 'heavyPerDay', 'writesPerDay', 'activeTokens'] as const satisfies readonly (keyof Limits)[]

// Starting numbers, to be tuned from real usage. nuxt.config.ts exposes them as runtime
// config, so NUXT_LIMITS_FREE_READS_PER_DAY=5000 (and so on) overrides one without code.
export const defaultLimits: Record<Plan, Limits> = {
  free: { burstPerMinute: 60, readsPerDay: 2000, heavyPerDay: 30, writesPerDay: 100, activeTokens: 5 },
  supporter: { burstPerMinute: 300, readsPerDay: 20000, heavyPerDay: 300, writesPerDay: 1000, activeTokens: 20 },
}

const dailyKey = { reads: 'readsPerDay', heavy: 'heavyPerDay', writes: 'writesPerDay' } as const satisfies Record<UsageClass, keyof Limits>

export function dailyLimit(limits: Limits, cls: UsageClass): number {
  return limits[dailyKey[cls]]
}

// The limits of a plan: the defaults, with any override from the runtime config that
// is a whole number of at least zero. Anything else (a typo in the env, a string) falls
// back to the default instead of taking the API down.
export function resolveLimits(plan: Plan, overrides: unknown): Limits {
  const mine = overrides && typeof overrides === 'object' ? (overrides as Record<string, unknown>)[plan] : undefined
  const out = { ...defaultLimits[plan] }
  if (!mine || typeof mine !== 'object') return out
  for (const key of limitKeys) {
    const raw = (mine as Record<string, unknown>)[key]
    const value = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : raw
    if (typeof value === 'number' && Number.isInteger(value) && value >= 0) out[key] = value
  }
  return out
}

export interface Entitlements {
  plan: Plan
  limits: Limits
}
