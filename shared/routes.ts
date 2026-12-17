import { conditionMatches, conditionProblem, conditionState, cveFacts, evaluateConditions, isConditionGroup, listState, noFacts } from './conditions'
import type { Condition, ConditionMatch, ConditionNode, VerdictValue } from './conditions'
import type { MatchableCve } from './types'
import { conditionsSchema } from './validation'

// A channel link of a watch: which alerts of the watch go to the channel and how the
// message reads. Stored on `watch_channels`. No conditions means everything goes.
export interface ChannelRoute {
  channelId: string
  // Conditions and groups of conditions, see shared/conditions.ts.
  conditions: ConditionNode[]
  // How the top list combines: all, any or none. "all" and "any" only differ with two or more.
  match: ConditionMatch
  // Text body with {{placeholders}}, see shared/template.ts. Null keeps the built-in text.
  template: string | null
}

// Fail open: a stored list that no longer validates sends everything. A route must
// never be the reason a security alert disappears.
export function storedConditions(raw: unknown): ConditionNode[] {
  const parsed = conditionsSchema.safeParse(raw)
  return parsed.success ? parsed.data : []
}

// Anything unknown is "all", the original behavior.
export function storedMatch(raw: unknown): ConditionMatch {
  return conditionMatches.find(m => m === raw) ?? 'all'
}

// The rows of an editor that the server would accept. A row still being filled in is
// left out when the form is saved, and so is a group that is left empty by that.
export function completeConditions(nodes: readonly ConditionNode[]): ConditionNode[] {
  return nodes.flatMap((node): ConditionNode[] => {
    if (!isConditionGroup(node)) return conditionProblem(node) === null ? [node] : []
    const conditions = completeConditions(node.conditions)
    return conditions.length ? [{ match: node.match, conditions }] : []
  })
}

// The match to store with a list: "any" and "all" only differ with two or more entries,
// while "none" also means something for one ("not X").
export function matchFor(conditions: readonly ConditionNode[], match: ConditionMatch): ConditionMatch {
  return conditions.length > 1 || (conditions.length === 1 && match === 'none') ? match : 'all'
}

// What a route is checked against: a CVE (a new one, or one added to KEV) or a release.
// `verdict` is the watch's verdict on the CVE once there is one; without it a condition on
// the verdict passes.
export type RouteSubject
  = | { kind: 'cve' | 'kev', cve: MatchableCve, verdict?: VerdictValue | null }
    | { kind: 'release' }

// A release has no CVE record, so conditions on CVE fields (severity, score, vector, ...)
// do not apply to it and are unknown. Only `kind` still filters, so a route can keep
// releases out of a channel (`kind` not in release) or send only them to one (`kind` in
// release). An unknown condition never decides, so with "any" or "none" such a route lets
// a release through: the rule that a route never hides an alert it cannot judge.
export function routeAllows(conditions: readonly ConditionNode[], subject: RouteSubject, match: ConditionMatch = 'all'): boolean {
  if (!conditions.length) return true
  if (subject.kind === 'release') {
    const releaseFacts = { ...noFacts, kind: 'release' }
    return listState(conditions, match, (c: Condition) => (c.field === 'kind' ? conditionState(c, releaseFacts) : 'unknown')) !== 'no'
  }
  return evaluateConditions(conditions, cveFacts(subject.cve, subject.kind, subject.verdict ?? null), match)
}
