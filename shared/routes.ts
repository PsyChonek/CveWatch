import { conditionMatches, conditionProblem, cveFacts, evaluateCondition, evaluateConditions, noFacts } from './conditions'
import type { Condition, ConditionMatch, VerdictValue } from './conditions'
import type { MatchableCve } from './types'
import { conditionsSchema } from './validation'

// A channel link of a watch: which alerts of the watch go to the channel and how the
// message reads. Stored on `watch_channels`. No conditions means everything goes.
export interface ChannelRoute {
  channelId: string
  conditions: Condition[]
  // Whether all conditions have to hold or one is enough. Only matters with two or more.
  match: ConditionMatch
  // Text body with {{placeholders}}, see shared/template.ts. Null keeps the built-in text.
  template: string | null
}

// Fail open: a stored list that no longer validates sends everything. A route must
// never be the reason a security alert disappears.
export function storedConditions(raw: unknown): Condition[] {
  const parsed = conditionsSchema.safeParse(raw)
  return parsed.success ? parsed.data : []
}

// Anything but "any" is "all", the original behavior.
export function storedMatch(raw: unknown): ConditionMatch {
  return conditionMatches.find(m => m === raw) ?? 'all'
}

// The rows of an editor that the server would accept. A row still being filled in is
// left out when the form is saved.
export function completeConditions(conditions: readonly Condition[]): Condition[] {
  return conditions.filter(c => conditionProblem(c) === null)
}

// What a route is checked against: a CVE (a new one, or one added to KEV) or a release.
// `verdict` is the watch's verdict on the CVE once there is one; without it a condition on
// the verdict passes.
export type RouteSubject
  = | { kind: 'cve' | 'kev', cve: MatchableCve, verdict?: VerdictValue | null }
    | { kind: 'release' }

// A release has no CVE record, so conditions on CVE fields (severity, score, vector, ...)
// do not apply to it and pass. Only `kind` still filters, so a route can keep releases
// out of a channel (`kind` not in release) or send only them to one (`kind` in release).
// With "any", a condition that does not apply counts as met, so such a route lets a
// release through: the rule that a route never hides an alert it cannot judge.
export function routeAllows(conditions: readonly Condition[], subject: RouteSubject, match: ConditionMatch = 'all'): boolean {
  if (!conditions.length) return true
  if (subject.kind === 'release') {
    const releaseFacts = { ...noFacts, kind: 'release' }
    const met = conditions.map(c => c.field !== 'kind' || evaluateCondition(c, releaseFacts))
    return match === 'any' ? met.some(Boolean) : met.every(Boolean)
  }
  return evaluateConditions(conditions, cveFacts(subject.cve, subject.kind, subject.verdict ?? null), match)
}
