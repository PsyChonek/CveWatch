import { eq } from 'drizzle-orm'
import { isPlan, resolveLimits } from '../../shared/entitlements'
import type { Entitlements, Limits, Plan } from '../../shared/entitlements'
import { useDb, schema } from './db'

// The limits of a plan, with the NUXT_LIMITS_<PLAN>_<NAME> overrides applied. Pure and
// synchronous for callers that already know the plan (the token lookup selects it).
export function limitsFor(plan: Plan): Limits {
  return resolveLimits(plan, useRuntimeConfig().limits)
}

// The one place that says what a user may do. Every tier-limited feature asks here, so
// moving a user to another plan changes them all, and no handler holds a number.
export async function entitlements(userId: string): Promise<Entitlements> {
  const [row] = await useDb().select({ plan: schema.users.plan }).from(schema.users).where(eq(schema.users.id, userId))
  const plan = isPlan(row?.plan) ? row.plan : 'free'
  return { plan, limits: limitsFor(plan) }
}

// What a team may do: the plan of its owner. Moving the team to another owner moves it
// to their plan.
export async function teamEntitlements(teamId: string): Promise<Entitlements> {
  const [row] = await useDb().select({ plan: schema.users.plan }).from(schema.teams)
    .innerJoin(schema.users, eq(schema.users.id, schema.teams.ownerId))
    .where(eq(schema.teams.id, teamId))
  const plan = isPlan(row?.plan) ? row.plan : 'free'
  return { plan, limits: limitsFor(plan) }
}
