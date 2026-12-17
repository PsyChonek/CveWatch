import type { CvssColumns } from './cvss'
import { containsTerm, normalizeText, parseCpe } from './text'
import type { MatchableCve, WatchFilters } from './types'

// One engine for "does this CVE pass these checks": watch filters and conditions, channel
// routes and anything an agent proposes later. A list combines its entries with `match`
// (all, any or none) and an entry is a condition or a group with a list of its own, so
// "(KEV or EPSS at least 10%) and not local" is one list. Missing data passes (fail open):
// a condition that cannot be judged is "unknown", and only a definite "no" at the top
// drops a CVE, so a CVE that lacks a vector or a score is never dropped by a condition on
// it, inside a "none" group too. Only `present` and `missing` ask about the data itself.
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
  // Whole-term search over the title, description and product names, like a keyword rule.
  text: { type: 'text' },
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

// How the entries of a list combine: every one has to hold ("all", the default and what
// the fixed watch filters use), one is enough ("any") or none may hold ("none", for "not").
export const conditionMatches = ['all', 'any', 'none'] as const
export type ConditionMatch = typeof conditionMatches[number]

// A nested list. An empty group is skipped, so a half-built editor never changes the result.
export interface ConditionGroup {
  match: ConditionMatch
  conditions: ConditionNode[]
}

export type ConditionNode = Condition | ConditionGroup

export function isConditionGroup(node: ConditionNode): node is ConditionGroup {
  return 'conditions' in node
}

// The top list counts as level 1, so groups nest two deep. Enough for "(A or (B and C))
// and D", and still something a person can read in the editor.
export const maxConditionDepth = 3
export const maxConditionEntries = 20
export const maxConditionLeaves = 40

// Every condition of a tree, groups flattened. `skipNegated` leaves out the ones under a
// "none" group, where a condition holding counts against the list.
export function conditionLeaves(nodes: readonly ConditionNode[], skipNegated = false): Condition[] {
  return nodes.flatMap((node) => {
    if (!isConditionGroup(node)) return [node]
    return skipNegated && node.match === 'none' ? [] : conditionLeaves(node.conditions, skipNegated)
  })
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
  // The normalized title, description and product names, as one entry.
  text: string[]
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
  text: [],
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
// Rules for a whole tree (nesting, size, fields a place does not allow) are in conditionTreeProblem.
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

// What one condition says about the facts. "unknown" is missing data, or a condition that
// cannot be compared; it never counts as a "no".
export type ConditionState = 'yes' | 'no' | 'unknown'

const state = (holds: boolean): ConditionState => (holds ? 'yes' : 'no')

export function conditionState(c: Condition, facts: ConditionFacts): ConditionState {
  const spec: FieldSpec = fieldSpecs[c.field]
  const fact = facts[c.field]
  const noData = fact === null || (Array.isArray(fact) && fact.length === 0)
  if (c.op === 'present') return state(!noData)
  if (c.op === 'missing') return state(noData)
  if (noData) return 'unknown'
  // A stored condition that no longer fits its field (a value type that changed, an
  // op that was removed) must not silence alerts, so it is unknown too.
  if (conditionProblem(c)) return 'unknown'

  switch (c.op) {
    case 'eq': return state(fact === c.value)
    case 'neq': return state(fact !== c.value)
    case 'in': return state((c.value as string[]).includes(fact as string))
    case 'notIn': return state(!(c.value as string[]).includes(fact as string))
    case 'gte':
    case 'lte': {
      const order = compareFact(spec, fact as string | number, c.value)
      if (order === null) return 'unknown'
      return state(c.op === 'gte' ? order >= 0 : order <= 0)
    }
    case 'contains': return state((fact as string[]).some(name => containsTerm(name, c.value as string)))
    case 'notContains': return state(!(fact as string[]).some(name => containsTerm(name, c.value as string)))
    default: return 'unknown'
  }
}

// Whether one condition lets the CVE through on its own: anything but a definite "no".
export function evaluateCondition(c: Condition, facts: ConditionFacts): boolean {
  return conditionState(c, facts) !== 'no'
}

// Three-valued: "all" is no as soon as one entry is no, "any" is yes as soon as one is yes,
// "none" is "any" turned around. Unknown stays unknown otherwise, so it never decides.
export function combineStates(match: ConditionMatch, states: readonly ConditionState[]): ConditionState {
  if (match === 'all') {
    if (states.includes('no')) return 'no'
    return states.includes('unknown') ? 'unknown' : 'yes'
  }
  const any: ConditionState = states.includes('yes') ? 'yes' : (states.includes('unknown') ? 'unknown' : 'no')
  if (match === 'any') return any
  return any === 'yes' ? 'no' : (any === 'no' ? 'yes' : 'unknown')
}

// The state of a list, or null when it has nothing to judge (empty, or only empty groups).
// `leaf` answers for one condition, so routes can treat fields that do not apply as unknown.
export function listState(nodes: readonly ConditionNode[], match: ConditionMatch, leaf: (c: Condition) => ConditionState): ConditionState | null {
  const states: ConditionState[] = []
  for (const node of nodes) {
    const s = isConditionGroup(node) ? listState(node.conditions, node.match, leaf) : leaf(node)
    if (s !== null) states.push(s)
  }
  return states.length ? combineStates(match, states) : null
}

// Whether a list lets the CVE through: anything but a definite "no". An empty list passes.
export function evaluateConditions(nodes: readonly ConditionNode[], facts: ConditionFacts, match: ConditionMatch = 'all'): boolean {
  return listState(nodes, match, c => conditionState(c, facts)) !== 'no'
}

// The first top-level entry that fails an "all" list, to say why something was dropped.
export function failedCondition(nodes: readonly ConditionNode[], facts: ConditionFacts): ConditionNode | null {
  const leaf = (c: Condition) => conditionState(c, facts)
  return nodes.find(node => (isConditionGroup(node) ? listState(node.conditions, node.match, leaf) : leaf(node)) === 'no') ?? null
}

export interface ConditionTreeLimits {
  // Fields this place does not allow, with the reason given to the user.
  forbidden?: Partial<Record<ConditionField, string>>
}

// Why a tree is not allowed (too deep, too big, an empty group, a field the place does not
// allow), or null. Each condition is checked on its own by conditionProblem.
export function conditionTreeProblem(nodes: readonly ConditionNode[], limits: ConditionTreeLimits = {}): string | null {
  const walk = (list: readonly ConditionNode[], depth: number): string | null => {
    if (list.length > maxConditionEntries) return `a list holds at most ${maxConditionEntries} entries`
    for (const node of list) {
      if (isConditionGroup(node)) {
        if (depth >= maxConditionDepth) return `groups nest at most ${maxConditionDepth - 1} levels deep`
        if (!node.conditions.length) return 'a group needs at least one condition'
        const problem = walk(node.conditions, depth + 1)
        if (problem) return problem
      }
      else if (limits.forbidden?.[node.field]) {
        return limits.forbidden[node.field]!
      }
    }
    return null
  }
  const problem = walk(nodes, 1)
  if (problem) return problem
  return conditionLeaves(nodes).length > maxConditionLeaves ? `at most ${maxConditionLeaves} conditions in all` : null
}

function isConditionShape(value: unknown): value is Condition {
  if (!value || typeof value !== 'object') return false
  const c = value as Record<string, unknown>
  return conditionFields.includes(c.field as ConditionField) && conditionOps.includes(c.op as ConditionOp)
}

// A stored tree that still has a valid shape, or null. Used where zod is not at hand
// (normalizeFilters); a condition with a stale value is kept and evaluates as unknown.
export function storedConditionTree(raw: unknown, limits: ConditionTreeLimits = {}): ConditionNode[] | null {
  const shaped = (value: unknown): boolean => {
    if (!Array.isArray(value)) return false
    return value.every((node) => {
      if (node && typeof node === 'object' && 'conditions' in node) {
        return conditionMatches.includes((node as ConditionGroup).match) && shaped((node as ConditionGroup).conditions)
      }
      return isConditionShape(node)
    })
  }
  if (!shaped(raw)) return null
  const nodes = raw as ConditionNode[]
  return conditionTreeProblem(nodes, limits) ? null : nodes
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
      text: cve.haystack ? [cve.haystack] : [],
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
// The watch's own conditions come last as one group; kevBypass does not touch them, since
// a person who wrote "EPSS at least 10%" by hand can add "or KEV" just as well.
export function filtersToConditions(filters: WatchFilters, subject: { kev?: boolean } = {}): ConditionNode[] {
  const out: ConditionNode[] = []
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
  if (filters.conditions?.length) out.push({ match: filters.match ?? 'all', conditions: filters.conditions })
  return out
}

// Fields a watch's own conditions cannot use: both are only known per alert, after matching.
export const watchConditionFields = conditionFields.filter(f => f !== 'kind' && f !== 'verdict')
export const watchConditionLimits: ConditionTreeLimits = {
  forbidden: {
    kind: 'kind applies to channel routes only, a watch matches before the alert kind is known',
    verdict: 'verdict applies to channel routes only, the relevance check runs after matching',
  },
}
