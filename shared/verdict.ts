import { featureInList } from './aliases'
import { cveFacts, evaluateConditions } from './conditions'
import type { Condition, VerdictValue } from './conditions'
import { insightConflict } from './insight'
import type { InsightFields } from './insight'
import { storedProfile } from './profile'
import type { ProfileFactId, WatchProfile } from './profile'
import type { MatchableCve } from './types'

// The verdict of one watch on one CVE: relevant, unsure or not_relevant, no model call.
// It reads the insight (what the CVE text says an attacker needs), the CVSS data and the
// watch's exposure profile. Rules run in the order of `verdictRuleIds`, the first that
// applies decides, and every result names its rule and the profile facts it used.
//
// Fail open. Only an explicit "no" in the profile ever rules a CVE out: a fact that is
// missing is unknown, not false. No insight, an insight that contradicts the CVSS vector,
// or no rule that fits all come out as unsure, and unsure is delivered like relevant.
// "Not relevant" never beats the always-deliver rules (KEV, critical and remote).

export type { VerdictValue } from './conditions'

export interface VerdictInsight {
  fields: InsightFields
  // The flag stored with the insight; the vector is checked again here, because the
  // score often arrives after the insight was made.
  conflict: boolean
}

export interface VerdictInput {
  cve: MatchableCve
  insight: VerdictInsight | null
  profile: WatchProfile
}

// In evaluation order. The locale files hold `verdict.reason.<id>` for each.
export const verdictRuleIds = [
  'always_deliver_kev',
  'always_deliver_critical_network',
  'no_insight',
  'insight_conflict',
  'local_only',
  'feature_not_enabled',
  'admin_sso_only',
  'user_interaction_untrusted_users',
  'internal_network_only',
  'exposed_network',
  'no_rule',
] as const
export type VerdictRuleId = typeof verdictRuleIds[number]

// What each rule does, in English, for MCP profile_schema: an agent that knows which fact
// moves which verdict can ask the user the right questions. Completeness is typed, and
// tests/unit/verdict.test.ts checks that it follows `verdictRuleIds`.
export const verdictRuleInfo: Record<VerdictRuleId, { verdict: VerdictValue, facts: ProfileFactId[], description: string }> = {
  always_deliver_kev: { verdict: 'relevant', facts: [], description: 'The CVE is in the CISA KEV catalog (exploited in the wild). Always delivered, whatever the profile says.' },
  always_deliver_critical_network: { verdict: 'relevant', facts: [], description: 'CVSS 9.0 or higher, reachable over the network, no privileges needed. Always delivered, whatever the profile says.' },
  no_insight: { verdict: 'unsure', facts: [], description: 'The CVE text has not been analysed, so nothing can be ruled out. Delivered normally.' },
  insight_conflict: { verdict: 'unsure', facts: [], description: 'The text analysis and the CVSS vector disagree on how far away the attacker can be. Neither is trusted; delivered normally.' },
  local_only: { verdict: 'not_relevant', facts: ['untrusted_shell_access'], description: 'The flaw needs local access and untrusted_shell_access is false.' },
  feature_not_enabled: { verdict: 'not_relevant', facts: ['modules'], description: 'The flaw needs an optional feature that is not in the modules list. Only applies when modules is given.' },
  admin_sso_only: { verdict: 'not_relevant', facts: ['admin_sso_only'], description: 'The flaw needs an administrator account and admin_sso_only is true.' },
  user_interaction_untrusted_users: { verdict: 'not_relevant', facts: ['untrusted_users'], description: 'The flaw needs a user to click or open something and untrusted_users is false.' },
  internal_network_only: { verdict: 'not_relevant', facts: ['internet_facing', 'untrusted_users'], description: 'The flaw is reached over the network, internet_facing is false and untrusted_users is false.' },
  exposed_network: { verdict: 'relevant', facts: ['internet_facing', 'modules'], description: 'The flaw is reachable over the network, internet_facing is true and the text names no limiting condition.' },
  no_rule: { verdict: 'unsure', facts: [], description: 'No rule applies, so the alert is delivered normally.' },
}

export interface VerdictResult {
  verdict: VerdictValue
  rule: VerdictRuleId
  // Ids of the profile facts the rule read, for example ["untrusted_shell_access"].
  facts: ProfileFactId[]
  // Short English text; the UI shows t(reasonKey, reasonParams) instead.
  reason: string
  reasonKey: string
  reasonParams: Record<string, string | number>
}

// A verdict as it leaves the system (webhooks, MCP, preview): the value, the rule that
// decided it, the profile facts it read and the English reason.
export interface VerdictView {
  value: VerdictValue
  rule: string
  reason: string
  facts: string[]
}

export function verdictView(result: VerdictResult): VerdictView {
  return { value: result.verdict, rule: result.rule, reason: result.reason, facts: result.facts }
}

function result(verdict: VerdictValue, rule: VerdictRuleId, reason: string, facts: ProfileFactId[] = [], params: Record<string, string | number> = {}): VerdictResult {
  return { verdict, rule, facts, reason, reasonKey: `verdict.reason.${rule}`, reasonParams: params }
}

// The always-deliver rules as conditions. `present` comes first because the engine lets
// missing data pass, which is right for a filter and wrong here: a CVE without a score
// or vector is not "critical and remote".
const kevConditions: Condition[] = [{ field: 'kev', op: 'eq', value: true }]
const criticalRemoteConditions: Condition[] = [
  { field: 'cvss', op: 'present' },
  { field: 'cvss', op: 'gte', value: 9 },
  { field: 'attackVector', op: 'present' },
  { field: 'attackVector', op: 'eq', value: 'network' },
  { field: 'privilegesRequired', op: 'present' },
  { field: 'privilegesRequired', op: 'eq', value: 'none' },
]

export function computeVerdict(input: VerdictInput): VerdictResult {
  const { cve, insight } = input
  const facts = cveFacts(cve)

  if (evaluateConditions(kevConditions, facts)) {
    return result('relevant', 'always_deliver_kev', 'Known to be exploited: it is in the CISA KEV catalog, so it is always delivered.')
  }
  if (evaluateConditions(criticalRemoteConditions, facts)) {
    return result('relevant', 'always_deliver_critical_network', `Critical (CVSS ${facts.cvss}) and exploitable over the network without privileges, so it is always delivered.`, [], { score: facts.cvss ?? 0 })
  }

  if (!insight) return result('unsure', 'no_insight', 'There is no analysis of the CVE text yet, so nothing can rule it out.')
  const { fields } = insight
  if (insight.conflict || insightConflict(fields, cve.vector)) {
    return result('unsure', 'insight_conflict', 'The text analysis and the CVSS vector disagree on how the flaw is reached, so neither is trusted.')
  }

  const profile = storedProfile(input.profile)

  if (fields.local_only === true && profile.untrusted_shell_access === false) {
    return result('not_relevant', 'local_only', 'Only someone with local access can trigger it, and you said untrusted people have no shell access.', ['untrusted_shell_access'])
  }

  // An empty list of modules means "not listed", not "none": it rules nothing out.
  const modules = profile.modules ?? []
  const features = fields.requires_feature
  const featureListed = features.some(feature => featureInList(feature, modules))
  if (features.length && modules.length && !featureListed) {
    return result('not_relevant', 'feature_not_enabled', `Needs ${features.join(', ')}, which is not among the modules you listed.`, ['modules'], { features: features.join(', ') })
  }

  if (fields.requires_admin === true && profile.admin_sso_only === true) {
    return result('not_relevant', 'admin_sso_only', 'Needs an administrator account, and your admins sign in only through single sign-on.', ['admin_sso_only'])
  }

  if (fields.requires_user_interaction === true && profile.untrusted_users === false) {
    return result('not_relevant', 'user_interaction_untrusted_users', 'Needs a user to click or open something, and you said no untrusted people use it.', ['untrusted_users'])
  }

  if (fields.attack_path === 'network' && profile.internet_facing === false && profile.untrusted_users === false) {
    return result('not_relevant', 'internal_network_only', 'It is reached over the network, but it is not exposed to the internet and has no untrusted users.', ['internet_facing', 'untrusted_users'])
  }

  // The one positive rule: reachable from the internet and no stated precondition left
  // to check. A feature the CVE needs only counts as met when the profile lists modules.
  const needsUnmetFeature = features.length > 0 && !featureListed
  if (
    fields.attack_path === 'network'
    && profile.internet_facing === true
    && fields.requires_admin !== true
    && fields.requires_non_default_config !== true
    && !needsUnmetFeature
  ) {
    return result('relevant', 'exposed_network', 'It is reachable over the network, your service is exposed to the internet, and the description names no condition that limits it.', features.length ? ['internet_facing', 'modules'] : ['internet_facing'])
  }

  return result('unsure', 'no_rule', 'Nothing in your profile rules it out or confirms it, so it is delivered as usual.')
}
