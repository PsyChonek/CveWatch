import type { CvssColumns } from './cvss'
import { containsTerm, normalizeText, parseCpe } from './text'
import type { MatchableCve, WatchFilters } from './types'

// One engine for "does this CVE pass these checks": watch filters today, channel
// routes and anything an agent proposes later. A condition list is ANDed. Missing data
// passes (fail open), so a CVE that lacks a vector or a score is never dropped by a
// condition on it; only `present` and `missing` ask about the data itself.
//
// To add a field: put it in `fieldSpecs`, add its fact to `ConditionFacts` and fill it
// in `cveFacts`. Nothing else changes. `verdict` is the one fact that belongs to a watch,
// not to the CVE: cveFacts leaves it unknown unless the caller passes the watch's verdict.

export const severities = ['none', 'low', 'medium', 'high', 'critical'] as const

// Named values, not the CVSS letters, so a stored condition reads on its own.
// User interaction folds CVSS 3 "required" and CVSS 4 "passive" and "active" into one.
export const attackVectors = ['network', 'adjacent', 'local', 'physical'] as const
const levels = ['low', 'high'] as const
const privileges = ['none', 'low', 'high'] as const
const interactions = ['none', 'required'] as const
const requirements = ['none', 'present'] as const
export const alertKinds = ['cve', 'kev', 'release'] as const
// What shared/verdict.ts decides for one watch. Unknown (no verdict yet) passes every condition.
export const verdicts = ['relevant', 'unsure', 'not_relevant'] as const
export type VerdictValue = typeof verdicts[number]

export type FieldSpec
  = | { type: 'enum', values: readonly string[], ordered?: boolean }
    | { type: 'number', min: number, max: number }
    | { type: 'boolean' }
    | { type: 'text' }

export const fieldSpecs = {
  severity: { type: 'enum', values: severities, ordered: true },
  cvss: { type: 'number', min: 0, max: 10 },
  // A probability, 0 to 1.
  epss: { type: 'number', min: 0, max: 1 },
  kev: { type: 'boolean' },
  attackVector: { type: 'enum', values: attackVectors },
  attackComplexity: { type: 'enum', values: levels },
  attackRequirements: { type: 'enum', values: requirements },
  privilegesRequired: { type: 'enum', values: privileges },
  userInteraction: { type: 'enum', values: interactions },
  kind: { type: 'enum', values: alertKinds },
  product: { type: 'text' },
  verdict: { type: 'enum', values: verdicts },
} as const satisfies Record<string, FieldSpec>

export type ConditionField = keyof typeof fieldSpecs
export const conditionFields = Object.keys(fieldSpecs) as [ConditionField, ...ConditionField[]]

export const conditionOps = ['eq', 'neq', 'in', 'notIn', 'gte', 'lte', 'contains', 'notContains', 'present', 'missing'] as const
export type ConditionOp = typeof conditionOps[number]

export type ConditionValue = string | number | boolean | string[]

export interface Condition {
  field: ConditionField
  op: ConditionOp
  // Not used by `present` and `missing`.
  value?: ConditionValue
}

// What a condition is checked against. Null (or an empty list) means unknown.
export interface ConditionFacts {
  severity: string | null
  cvss: number | null
  epss: number | null
  kev: boolean
  attackVector: string | null
  attackComplexity: string | null
  attackRequirements: string | null
  privilegesRequired: string | null
  userInteraction: string | null
  kind: string | null
  // Lower-cased vendor and product names, one per affected entry, CPE and package.
  product: string[]
  // The verdict of the watch being checked; null until one has been computed.
  verdict: string | null
}

// Facts for a subject that has no CVE record behind it (a release alert).
export const noFacts: ConditionFacts = {
  severity: null,
  cvss: null,
  epss: null,
  kev: false,
  attackVector: null,
  attackComplexity: null,
  attackRequirements: null,
  privilegesRequired: null,
  userInteraction: null,
  kind: null,
  product: [],
  verdict: null,
}

export function opsFor(spec: FieldSpec): readonly ConditionOp[] {
  switch (spec.type) {
    case 'enum': return spec.ordered
      ? ['eq', 'neq', 'in', 'notIn', 'gte', 'lte', 'present', 'missing']
      : ['eq', 'neq', 'in', 'notIn', 'present', 'missing']
    case 'number': return ['gte', 'lte', 'present', 'missing']
    case 'boolean': return ['eq', 'neq']
    case 'text': return ['contains', 'notContains', 'present', 'missing']
  }
}

function scalarProblem(spec: FieldSpec, value: unknown): string | null {
  switch (spec.type) {
    case 'enum': return typeof value === 'string' && spec.values.includes(value) ? null : `value must be one of ${spec.values.join(', ')}`
    case 'number': return typeof value === 'number' && value >= spec.min && value <= spec.max ? null : `value must be a number from ${spec.min} to ${spec.max}`
    case 'boolean': return typeof value === 'boolean' ? null : 'value must be true or false'
    case 'text': return typeof value === 'string' && normalizeText(value).length >= 2 && value.length <= 100 ? null : 'value must be 2 to 100 characters'
  }
}

// Why a condition is not allowed, or null when it is. Used by the zod schema.
export function conditionProblem(c: { field: ConditionField, op: ConditionOp, value?: unknown }): string | null {
  const spec: FieldSpec = fieldSpecs[c.field]
  if (!opsFor(spec).includes(c.op)) return `${c.field} does not support ${c.op}`
  if (c.op === 'present' || c.op === 'missing') return c.value === undefined ? null : `${c.op} takes no value`
  if (c.op === 'in' || c.op === 'notIn') {
    if (!Array.isArray(c.value) || !c.value.length || c.value.length > 20) return 'value must be a list of 1 to 20 items'
    return c.value.map(v => scalarProblem(spec, v)).find(Boolean) ?? null
  }
  return scalarProblem(spec, c.value)
}

const severityRank = (value: string) => severities.indexOf(value as typeof severities[number])

function compareFact(spec: FieldSpec, fact: string | number, value: unknown): number | null {
  if (spec.type === 'number') return typeof fact === 'number' && typeof value === 'number' ? fact - value : null
  if (spec.type === 'enum' && spec.ordered && typeof fact === 'string' && typeof value === 'string') {
    const [a, b] = [severityRank(fact), severityRank(value)]
    return a < 0 || b < 0 ? null : a - b
  }
  return null
}

export function evaluateCondition(c: Condition, facts: ConditionFacts): boolean {
  const spec: FieldSpec = fieldSpecs[c.field]
  const fact = facts[c.field]
  const noData = fact === null || (Array.isArray(fact) && fact.length === 0)
  if (c.op === 'present') return !noData
  if (c.op === 'missing') return noData
  if (noData) return true
  // A stored condition that no longer fits its field (a value type that changed, an
  // op that was removed) must not silence alerts, so it passes too.
  if (conditionProblem(c)) return true

  switch (c.op) {
    case 'eq': return fact === c.value
    case 'neq': return fact !== c.value
    case 'in': return (c.value as string[]).includes(fact as string)
    case 'notIn': return !(c.value as string[]).includes(fact as string)
    case 'gte': {
      const order = compareFact(spec, fact as string | number, c.value)
      return order === null || order >= 0
    }
    case 'lte': {
      const order = compareFact(spec, fact as string | number, c.value)
      return order === null || order <= 0
    }
    case 'contains': return (fact as string[]).some(name => containsTerm(name, c.value as string))
    case 'notContains': return !(fact as string[]).some(name => containsTerm(name, c.value as string))
    default: return true
  }
}

// How a list of conditions combines: every one has to hold ("all", the default and what
// watch filters use) or one is enough ("any", for channel routes). An empty list lets
// everything through either way. Missing data still passes each condition, so "any" also
// passes when one of its conditions cannot be judged.
export const conditionMatches = ['all', 'any'] as const
export type ConditionMatch = typeof conditionMatches[number]

export function evaluateConditions(conditions: readonly Condition[], facts: ConditionFacts, match: ConditionMatch = 'all'): boolean {
  if (!conditions.length) return true
  return match === 'any' ? conditions.some(c => evaluateCondition(c, facts)) : conditions.every(c => evaluateCondition(c, facts))
}

// The first condition that fails, to say why something was dropped.
export function failedCondition(conditions: readonly Condition[], facts: ConditionFacts): Condition | null {
  return conditions.find(c => !evaluateCondition(c, facts)) ?? null
}

const byLetter = <T extends string>(map: Record<string, T>, letter: string | null): T | null => (letter ? map[letter] ?? null : null)

const vectorNames = {
  av: { N: 'network', A: 'adjacent', L: 'local', P: 'physical' },
  ac: { L: 'low', H: 'high' },
  at: { N: 'none', P: 'present' },
  pr: { N: 'none', L: 'low', H: 'high' },
  ui: { N: 'none', R: 'required', P: 'required', A: 'required' },
} as const

export function vectorFacts(vector: CvssColumns): Pick<ConditionFacts, 'attackVector' | 'attackComplexity' | 'attackRequirements' | 'privilegesRequired' | 'userInteraction'> {
  return {
    attackVector: byLetter(vectorNames.av, vector.av),
    attackComplexity: byLetter(vectorNames.ac, vector.ac),
    attackRequirements: byLetter(vectorNames.at, vector.at),
    privilegesRequired: byLetter(vectorNames.pr, vector.pr),
    userInteraction: byLetter(vectorNames.ui, vector.ui),
  }
}

function productNames(cve: MatchableCve): string[] {
  const names = new Set<string>()
  for (const a of cve.affected) {
    names.add(normalizeText(`${a.vendor} ${a.product}`))
    if (a.packageName) names.add(normalizeText(a.packageName))
  }
  for (const cpe of cve.cpes) {
    const parsed = parseCpe(cpe)
    if (parsed) names.add(`${parsed.vendor} ${parsed.product}`.trim())
  }
  for (const p of cve.packages) names.add(normalizeText(p.name))
  names.delete('')
  return [...names]
}

// Dispatch tests one CVE object against every watch, so build its facts once.
const factsCache = new WeakMap<MatchableCve, ConditionFacts>()

// `kind` is the alert kind; leave it out when the question is about the CVE alone.
// `verdict` is the watch's verdict on this CVE, for routes that filter on it.
export function cveFacts(cve: MatchableCve, kind: ConditionFacts['kind'] = null, verdict: VerdictValue | null = null): ConditionFacts {
  let facts = factsCache.get(cve)
  if (!facts) {
    const severity = cve.severity?.toLowerCase() ?? null
    facts = {
      severity: severity !== null && severityRank(severity) >= 0 ? severity : null,
      cvss: cve.cvssScore,
      epss: cve.epss,
      kev: Boolean(cve.kevAddedAt),
      ...vectorFacts(cve.vector),
      kind: null,
      product: productNames(cve),
      verdict: null,
    }
    factsCache.set(cve, facts)
  }
  return kind === null && verdict === null ? facts : { ...facts, kind: kind ?? facts.kind, verdict: verdict ?? facts.verdict }
}

// A watch's filters as conditions, so watches and routes share one evaluator.
// Exclude terms are text search over the whole record and stay in the matcher.
// `subject.kev` says the CVE is on the KEV list: with `kevBypass` on, the score
// thresholds then do not apply (the vector filters still do, they describe reachability).
export function filtersToConditions(filters: WatchFilters, subject: { kev?: boolean } = {}): Condition[] {
  const out: Condition[] = []
  const scored = !(filters.kevBypass && subject.kev)
  if (filters.kevOnly) out.push({ field: 'kev', op: 'eq', value: true })
  if (filters.minCvss !== null && scored) {
    if (!filters.includeUnscored) out.push({ field: 'cvss', op: 'present' })
    out.push({ field: 'cvss', op: 'gte', value: filters.minCvss })
  }
  if (filters.minEpss !== null && scored) {
    if (!filters.includeUnscoredEpss) out.push({ field: 'epss', op: 'present' })
    out.push({ field: 'epss', op: 'gte', value: filters.minEpss })
  }
  if (filters.networkOnly) out.push({ field: 'attackVector', op: 'eq', value: 'network' })
  if (filters.noPrivileges) out.push({ field: 'privilegesRequired', op: 'eq', value: 'none' })
  if (filters.noUserInteraction) out.push({ field: 'userInteraction', op: 'eq', value: 'none' })
  return out
}
