import { describe, expect, it } from 'vitest'
import { combineStates, conditionFields, conditionLeaves, conditionProblem, conditionTreeProblem, cveFacts, evaluateCondition, evaluateConditions, failedCondition, filtersToConditions, storedConditionTree, vectorFacts, watchConditionLimits } from '../../shared/conditions'
import type { Condition, ConditionFacts, ConditionNode } from '../../shared/conditions'
import { cvssColumns } from '../../shared/cvss'
import { defaultFilters } from '../../shared/types'
import type { MatchableCve, WatchFilters } from '../../shared/types'
import { conditionSchema, conditionsSchema, watchConditionsSchema } from '../../shared/validation'

const noFacts: ConditionFacts = {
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
  verdict: null,
  product: [],
  text: [],
}

const facts = (over: Partial<ConditionFacts>): ConditionFacts => ({ ...noFacts, ...over })

function cve(over: Partial<MatchableCve> = {}): MatchableCve {
  return {
    id: 'CVE-2026-0001',
    title: null,
    description: '',
    haystack: '',
    affected: [],
    cpes: [],
    packages: [],
    references: [],
    cvssScore: null,
    severity: null,
    vector: cvssColumns(null),
    epss: null,
    kevAddedAt: null,
    ...over,
  }
}

describe('evaluateCondition', () => {
  it('compares enum values with eq, neq, in and notIn', () => {
    const f = facts({ attackVector: 'network' })
    expect(evaluateCondition({ field: 'attackVector', op: 'eq', value: 'network' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'attackVector', op: 'eq', value: 'local' }, f)).toBe(false)
    expect(evaluateCondition({ field: 'attackVector', op: 'neq', value: 'local' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'attackVector', op: 'in', value: ['network', 'adjacent'] }, f)).toBe(true)
    expect(evaluateCondition({ field: 'attackVector', op: 'in', value: ['local', 'physical'] }, f)).toBe(false)
    expect(evaluateCondition({ field: 'attackVector', op: 'notIn', value: ['local', 'physical'] }, f)).toBe(true)
    expect(evaluateCondition({ field: 'attackVector', op: 'notIn', value: ['network'] }, f)).toBe(false)
  })

  it('orders severities, not their spelling', () => {
    const f = facts({ severity: 'high' })
    expect(evaluateCondition({ field: 'severity', op: 'gte', value: 'medium' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'severity', op: 'gte', value: 'high' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'severity', op: 'gte', value: 'critical' }, f)).toBe(false)
    expect(evaluateCondition({ field: 'severity', op: 'lte', value: 'medium' }, f)).toBe(false)
    expect(evaluateCondition({ field: 'severity', op: 'lte', value: 'critical' }, f)).toBe(true)
  })

  it('compares scores with gte and lte', () => {
    expect(evaluateCondition({ field: 'cvss', op: 'gte', value: 7 }, facts({ cvss: 7 }))).toBe(true)
    expect(evaluateCondition({ field: 'cvss', op: 'gte', value: 7 }, facts({ cvss: 6.9 }))).toBe(false)
    expect(evaluateCondition({ field: 'cvss', op: 'lte', value: 4 }, facts({ cvss: 4.1 }))).toBe(false)
    expect(evaluateCondition({ field: 'epss', op: 'gte', value: 0.1 }, facts({ epss: 0.5 }))).toBe(true)
    expect(evaluateCondition({ field: 'epss', op: 'gte', value: 0.1 }, facts({ epss: 0.01 }))).toBe(false)
  })

  it('checks booleans', () => {
    expect(evaluateCondition({ field: 'kev', op: 'eq', value: true }, facts({ kev: true }))).toBe(true)
    expect(evaluateCondition({ field: 'kev', op: 'eq', value: true }, facts({ kev: false }))).toBe(false)
    expect(evaluateCondition({ field: 'kev', op: 'neq', value: true }, facts({ kev: false }))).toBe(true)
  })

  it('searches product names for whole terms', () => {
    const f = facts({ product: ['microsoft .net framework 4.8', 'redhat build keycloak'] })
    expect(evaluateCondition({ field: 'product', op: 'contains', value: 'keycloak' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'product', op: 'contains', value: '.NET Framework' }, f)).toBe(true)
    expect(evaluateCondition({ field: 'product', op: 'contains', value: 'cloak' }, f)).toBe(false)
    expect(evaluateCondition({ field: 'product', op: 'notContains', value: 'keycloak' }, f)).toBe(false)
    expect(evaluateCondition({ field: 'product', op: 'notContains', value: 'nginx' }, f)).toBe(true)
  })

  it('lets missing data pass every comparison', () => {
    const ops: Condition[] = [
      { field: 'attackVector', op: 'eq', value: 'network' },
      { field: 'attackVector', op: 'neq', value: 'network' },
      { field: 'attackVector', op: 'in', value: ['network'] },
      { field: 'attackVector', op: 'notIn', value: ['network'] },
      { field: 'severity', op: 'gte', value: 'critical' },
      { field: 'cvss', op: 'gte', value: 10 },
      { field: 'cvss', op: 'lte', value: 0 },
      { field: 'epss', op: 'gte', value: 1 },
      { field: 'product', op: 'contains', value: 'nginx' },
      { field: 'product', op: 'notContains', value: 'nginx' },
      { field: 'verdict', op: 'eq', value: 'relevant' },
      { field: 'verdict', op: 'neq', value: 'not_relevant' },
    ]
    for (const c of ops) expect(evaluateCondition(c, noFacts), `${c.field} ${c.op}`).toBe(true)
  })

  it('asks about the data itself with present and missing', () => {
    expect(evaluateCondition({ field: 'cvss', op: 'present' }, noFacts)).toBe(false)
    expect(evaluateCondition({ field: 'cvss', op: 'present' }, facts({ cvss: 0 }))).toBe(true)
    expect(evaluateCondition({ field: 'cvss', op: 'missing' }, noFacts)).toBe(true)
    expect(evaluateCondition({ field: 'attackVector', op: 'missing' }, facts({ attackVector: 'local' }))).toBe(false)
    expect(evaluateCondition({ field: 'product', op: 'present' }, noFacts)).toBe(false)
    expect(evaluateCondition({ field: 'product', op: 'present' }, facts({ product: ['nginx'] }))).toBe(true)
  })

  it('lets a stored condition that no longer fits its field pass', () => {
    const stale = [
      { field: 'cvss', op: 'eq', value: 5 },
      { field: 'severity', op: 'eq', value: 'catastrophic' },
      { field: 'attackVector', op: 'in', value: 'network' },
      { field: 'cvss', op: 'gte', value: 'high' },
    ] as Condition[]
    for (const c of stale) expect(evaluateCondition(c, facts({ cvss: 1, severity: 'low', attackVector: 'local' })), `${c.field} ${c.op}`).toBe(true)
  })
})

describe('evaluateConditions', () => {
  const list: Condition[] = [
    { field: 'attackVector', op: 'eq', value: 'network' },
    { field: 'privilegesRequired', op: 'eq', value: 'none' },
  ]

  it('ANDs the list and passes an empty one', () => {
    expect(evaluateConditions([], noFacts)).toBe(true)
    expect(evaluateConditions(list, facts({ attackVector: 'network', privilegesRequired: 'none' }))).toBe(true)
    expect(evaluateConditions(list, facts({ attackVector: 'network', privilegesRequired: 'low' }))).toBe(false)
  })

  it('with "any", one condition that holds is enough', () => {
    const both = facts({ attackVector: 'network', privilegesRequired: 'none' })
    const one = facts({ attackVector: 'network', privilegesRequired: 'low' })
    const neither = facts({ attackVector: 'local', privilegesRequired: 'low' })
    expect(evaluateConditions(list, both, 'any')).toBe(true)
    expect(evaluateConditions(list, one, 'any')).toBe(true)
    expect(evaluateConditions(list, neither, 'any')).toBe(false)
    expect(evaluateConditions(list, one, 'all')).toBe(false)
    expect(evaluateConditions(list, one)).toBe(false)
  })

  it('passes an empty list whichever way it combines', () => {
    expect(evaluateConditions([], noFacts, 'any')).toBe(true)
    expect(evaluateConditions([], noFacts, 'all')).toBe(true)
  })

  it('still lets missing data pass, so "any" also passes when one condition cannot be judged', () => {
    expect(evaluateConditions(list, facts({ attackVector: 'local' }), 'any')).toBe(true)
    expect(evaluateConditions(list, facts({ attackVector: 'local' }), 'all')).toBe(false)
  })

  it('names the first condition that fails', () => {
    expect(failedCondition(list, facts({ attackVector: 'local', privilegesRequired: 'low' }))).toEqual(list[0])
    expect(failedCondition(list, facts({ attackVector: 'network', privilegesRequired: 'low' }))).toEqual(list[1])
    expect(failedCondition(list, facts({ attackVector: 'network', privilegesRequired: 'none' }))).toBeNull()
  })
})

describe('conditionProblem and the zod schema', () => {
  it('accepts a valid condition of each kind', () => {
    const valid: unknown[] = [
      { field: 'severity', op: 'gte', value: 'high' },
      { field: 'severity', op: 'in', value: ['high', 'critical'] },
      { field: 'cvss', op: 'gte', value: 7.5 },
      { field: 'epss', op: 'lte', value: 0.2 },
      { field: 'kev', op: 'eq', value: true },
      { field: 'attackVector', op: 'notIn', value: ['local', 'physical'] },
      { field: 'userInteraction', op: 'eq', value: 'none' },
      { field: 'kind', op: 'eq', value: 'kev' },
      { field: 'product', op: 'contains', value: 'keycloak' },
      { field: 'cvss', op: 'missing' },
    ]
    for (const c of valid) expect(conditionSchema.safeParse(c).success, JSON.stringify(c)).toBe(true)
  })

  it('rejects an op the field does not support', () => {
    expect(conditionSchema.safeParse({ field: 'cvss', op: 'eq', value: 5 }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'attackVector', op: 'gte', value: 'local' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'kev', op: 'in', value: [true] }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'product', op: 'eq', value: 'nginx' }).success).toBe(false)
  })

  it('rejects values outside the field domain', () => {
    expect(conditionSchema.safeParse({ field: 'cvss', op: 'gte', value: 11 }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'epss', op: 'gte', value: 50 }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'severity', op: 'eq', value: 'catastrophic' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'attackVector', op: 'eq', value: 'N' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'kev', op: 'eq', value: 'yes' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'product', op: 'contains', value: 'x' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'attackVector', op: 'in', value: [] }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'attackVector', op: 'in', value: 'network' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'attackVector', op: 'in', value: ['network', 'moon'] }).success).toBe(false)
  })

  it('wants no value for present and missing, and a value for the rest', () => {
    expect(conditionProblem({ field: 'cvss', op: 'present', value: 1 })).not.toBeNull()
    expect(conditionProblem({ field: 'cvss', op: 'gte' })).not.toBeNull()
  })

  it('rejects unknown fields and ops and caps the list length', () => {
    expect(conditionSchema.safeParse({ field: 'verdictish', op: 'eq', value: 'relevant' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'cvss', op: 'between', value: 5 }).success).toBe(false)
    expect(conditionsSchema.safeParse(Array.from({ length: 21 }, () => ({ field: 'kev', op: 'eq', value: true }))).success).toBe(false)
  })

  it('lists every field the schema accepts', () => {
    expect([...conditionFields].sort()).toEqual(['attackComplexity', 'attackRequirements', 'attackVector', 'cvss', 'epss', 'kev', 'kind', 'privilegesRequired', 'product', 'severity', 'text', 'userInteraction', 'verdict'])
  })
})

describe('the verdict field', () => {
  it('compares the verdict of a watch and fails open until one exists', () => {
    const notRelevant: Condition = { field: 'verdict', op: 'neq', value: 'not_relevant' }
    expect(evaluateCondition(notRelevant, facts({ verdict: 'not_relevant' }))).toBe(false)
    expect(evaluateCondition(notRelevant, facts({ verdict: 'unsure' }))).toBe(true)
    expect(evaluateCondition(notRelevant, noFacts)).toBe(true)
    expect(evaluateCondition({ field: 'verdict', op: 'in', value: ['relevant', 'unsure'] }, facts({ verdict: 'unsure' }))).toBe(true)
    expect(evaluateCondition({ field: 'verdict', op: 'present' }, noFacts)).toBe(false)
  })

  it('accepts the three verdicts and nothing else', () => {
    for (const value of ['relevant', 'unsure', 'not_relevant']) {
      expect(conditionSchema.safeParse({ field: 'verdict', op: 'eq', value }).success).toBe(true)
    }
    expect(conditionSchema.safeParse({ field: 'verdict', op: 'eq', value: 'maybe' }).success).toBe(false)
    expect(conditionSchema.safeParse({ field: 'verdict', op: 'gte', value: 'relevant' }).success).toBe(false)
  })

  it('puts the verdict a caller computed into the facts of a CVE', () => {
    expect(cveFacts(cve()).verdict).toBeNull()
    expect(cveFacts(cve(), null, 'not_relevant').verdict).toBe('not_relevant')
    // The cached base facts must not keep the last verdict.
    expect(cveFacts(cve()).verdict).toBeNull()
  })
})

describe('vectorFacts and cveFacts', () => {
  it('names the vector letters and folds user interaction into none or required', () => {
    expect(vectorFacts(cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H'))).toEqual({
      attackVector: 'network', attackComplexity: 'low', attackRequirements: null, privilegesRequired: 'none', userInteraction: 'required',
    })
    expect(vectorFacts(cvssColumns('CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'))).toEqual({
      attackVector: 'physical', attackComplexity: 'high', attackRequirements: 'present', privilegesRequired: 'high', userInteraction: 'required',
    })
    expect(vectorFacts(cvssColumns('CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'))).toMatchObject({ attackVector: 'adjacent', attackRequirements: 'none', userInteraction: 'none' })
    expect(vectorFacts(cvssColumns(null)).attackVector).toBeNull()
  })

  it('builds facts from a CVE', () => {
    const f = cveFacts(cve({
      cvssScore: 9.8,
      severity: 'CRITICAL',
      vector: cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
      epss: 0.4,
      kevAddedAt: '2026-12-01',
      affected: [{ vendor: 'Red Hat', product: 'Build of Keycloak 26.4', packageName: 'keycloak-services' }],
      cpes: ['cpe:2.3:a:redhat:build_keycloak:26.4:*:*:*:*:*:*:*'],
      packages: [{ ecosystem: 'maven', name: 'org.keycloak:keycloak-services' }],
    }), 'kev')
    expect(f).toMatchObject({ severity: 'critical', cvss: 9.8, epss: 0.4, kev: true, attackVector: 'network', privilegesRequired: 'none', userInteraction: 'none', kind: 'kev' })
    expect(f.product).toEqual(expect.arrayContaining(['red hat build of keycloak 26.4', 'keycloak-services', 'redhat build keycloak', 'org.keycloak:keycloak-services']))
  })

  it('leaves unknown severities and missing data as null, and kind unset by default', () => {
    const f = cveFacts(cve({ severity: 'SEVERE' }))
    expect(f.severity).toBeNull()
    expect(f.kind).toBeNull()
    expect(f.kev).toBe(false)
    expect(f.product).toEqual([])
  })
})

describe('filtersToConditions', () => {
  const f = (over: Partial<WatchFilters>): WatchFilters => ({ ...defaultFilters, ...over })

  it('makes no conditions out of the default filters', () => {
    expect(filtersToConditions(defaultFilters)).toEqual([])
  })

  it('turns each filter into a condition', () => {
    expect(filtersToConditions(f({ kevOnly: true }))).toEqual([{ field: 'kev', op: 'eq', value: true }])
    expect(filtersToConditions(f({ minEpss: 0.1 }))).toEqual([{ field: 'epss', op: 'gte', value: 0.1 }])
    expect(filtersToConditions(f({ networkOnly: true, noPrivileges: true, noUserInteraction: true }))).toEqual([
      { field: 'attackVector', op: 'eq', value: 'network' },
      { field: 'privilegesRequired', op: 'eq', value: 'none' },
      { field: 'userInteraction', op: 'eq', value: 'none' },
    ])
  })

  it('keeps unscored CVEs only when asked', () => {
    const conditions = (includeUnscored: boolean) => filtersToConditions(f({ minCvss: 7, includeUnscored }))
    expect(evaluateConditions(conditions(true), noFacts)).toBe(true)
    expect(evaluateConditions(conditions(false), noFacts)).toBe(false)
    expect(evaluateConditions(conditions(true), facts({ cvss: 6.9 }))).toBe(false)
    expect(evaluateConditions(conditions(false), facts({ cvss: 7 }))).toBe(true)
  })

  it('waits for an EPSS score only when asked', () => {
    const conditions = (includeUnscoredEpss: boolean) => filtersToConditions(f({ minEpss: 0.1, includeUnscoredEpss }))
    expect(evaluateConditions(conditions(true), noFacts)).toBe(true)
    expect(evaluateConditions(conditions(false), noFacts)).toBe(false)
    expect(evaluateConditions(conditions(false), facts({ epss: 0.1 }))).toBe(true)
  })

  it('lets a KEV entry skip the score minimums but not the vector filters', () => {
    const filters = f({ minCvss: 9, includeUnscored: false, minEpss: 0.5, includeUnscoredEpss: false, networkOnly: true })
    expect(filtersToConditions(filters, { kev: true })).toEqual([{ field: 'attackVector', op: 'eq', value: 'network' }])
    expect(filtersToConditions(filters, { kev: false })).toHaveLength(5)
    expect(filtersToConditions({ ...filters, kevBypass: false }, { kev: true })).toHaveLength(5)
  })

  it('only produces conditions the schema accepts', () => {
    const all = f({ kevOnly: true, minCvss: 9, includeUnscored: false, minEpss: 0.5, includeUnscoredEpss: false, networkOnly: true, noPrivileges: true, noUserInteraction: true })
    expect(conditionsSchema.safeParse(filtersToConditions(all)).success).toBe(true)
  })
})

describe('condition groups', () => {
  const kev: Condition = { field: 'kev', op: 'eq', value: true }
  const epss10: Condition = { field: 'epss', op: 'gte', value: 0.1 }
  const local: Condition = { field: 'attackVector', op: 'eq', value: 'local' }
  // "On KEV or EPSS at least 10%, and not local", the case the flat list could not say.
  const exploited: ConditionNode[] = [{ match: 'any', conditions: [kev, epss10] }, { match: 'none', conditions: [local] }]

  it('combines nested groups with and, or and not', () => {
    expect(evaluateConditions(exploited, facts({ kev: true, epss: 0.01, attackVector: 'network' }))).toBe(true)
    expect(evaluateConditions(exploited, facts({ kev: false, epss: 0.3, attackVector: 'network' }))).toBe(true)
    expect(evaluateConditions(exploited, facts({ kev: false, epss: 0.01, attackVector: 'network' }))).toBe(false)
    expect(evaluateConditions(exploited, facts({ kev: true, epss: 0.5, attackVector: 'local' }))).toBe(false)
  })

  it('never lets missing data decide, inside "none" either', () => {
    // No vector: "not local" cannot be judged, so it does not block.
    expect(evaluateConditions(exploited, facts({ kev: true }))).toBe(true)
    // No EPSS and not on KEV: the "any" group is unknown, which passes.
    expect(evaluateConditions(exploited, facts({ kev: false, attackVector: 'network' }))).toBe(true)
    expect(evaluateConditions([local], facts({}), 'none')).toBe(true)
  })

  it('treats "none" at the top as not any', () => {
    expect(evaluateConditions([kev, local], facts({ kev: false, attackVector: 'network' }), 'none')).toBe(true)
    expect(evaluateConditions([kev, local], facts({ kev: true, attackVector: 'network' }), 'none')).toBe(false)
  })

  it('nests three levels: (A or (B and C)) and D', () => {
    const critical: Condition = { field: 'severity', op: 'gte', value: 'critical' }
    const remote: Condition = { field: 'attackVector', op: 'eq', value: 'network' }
    const nested: ConditionNode[] = [{ match: 'any', conditions: [kev, { match: 'all', conditions: [critical, remote] }] }, epss10]
    expect(evaluateConditions(nested, facts({ severity: 'critical', attackVector: 'network', epss: 0.2 }))).toBe(true)
    expect(evaluateConditions(nested, facts({ severity: 'critical', attackVector: 'local', epss: 0.2 }))).toBe(false)
    expect(evaluateConditions(nested, facts({ kev: true, severity: 'low', attackVector: 'local', epss: 0.2 }))).toBe(true)
    expect(evaluateConditions(nested, facts({ kev: true, epss: 0.01 }))).toBe(false)
  })

  it('skips empty groups, so a half-built editor changes nothing', () => {
    const empty: ConditionNode = { match: 'any', conditions: [] }
    expect(evaluateConditions([empty], facts({}))).toBe(true)
    expect(evaluateConditions([kev, empty], facts({ kev: false }), 'any')).toBe(false)
  })

  it('names a failing group', () => {
    expect(failedCondition(exploited, facts({ kev: false, epss: 0.01 }))).toEqual(exploited[0])
  })

  it('combines three states', () => {
    expect(combineStates('all', ['yes', 'unknown'])).toBe('unknown')
    expect(combineStates('all', ['unknown', 'no'])).toBe('no')
    expect(combineStates('any', ['no', 'unknown'])).toBe('unknown')
    expect(combineStates('any', ['no', 'yes'])).toBe('yes')
    expect(combineStates('none', ['no', 'no'])).toBe('yes')
    expect(combineStates('none', ['no', 'unknown'])).toBe('unknown')
  })

  it('lists the leaves, optionally without the negated ones', () => {
    expect(conditionLeaves(exploited)).toEqual([kev, epss10, local])
    expect(conditionLeaves(exploited, true)).toEqual([kev, epss10])
  })
})

describe('the text field', () => {
  it('searches title, description and product names for whole terms', () => {
    const record = cve({ haystack: 'admin console allows privilege escalation \n keycloak keycloak' })
    expect(evaluateConditions([{ field: 'text', op: 'contains', value: 'admin console' }], cveFacts(record))).toBe(true)
    expect(evaluateConditions([{ field: 'text', op: 'contains', value: 'console admin' }], cveFacts(record))).toBe(false)
    expect(evaluateConditions([{ field: 'text', op: 'notContains', value: 'escalation' }], cveFacts(record))).toBe(false)
  })
})

describe('condition trees in the schema', () => {
  const leaf = { field: 'kev', op: 'eq', value: true }

  it('accepts groups two levels deep and refuses a third', () => {
    expect(conditionsSchema.safeParse([{ match: 'any', conditions: [leaf, { match: 'none', conditions: [leaf] }] }]).success).toBe(true)
    const tooDeep = [{ match: 'any', conditions: [{ match: 'all', conditions: [{ match: 'any', conditions: [leaf] }] }] }]
    expect(conditionsSchema.safeParse(tooDeep).success).toBe(false)
  })

  it('refuses an empty group and too many conditions in all', () => {
    expect(conditionsSchema.safeParse([{ match: 'any', conditions: [] }]).success).toBe(false)
    const many = Array.from({ length: 3 }, () => ({ match: 'any', conditions: Array.from({ length: 15 }, () => leaf) }))
    const result = conditionsSchema.safeParse(many)
    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('at most 40')
  })

  it('says what is wrong inside a group instead of a bare "Invalid input"', () => {
    const result = conditionsSchema.safeParse([{ match: 'any', conditions: [{ field: 'cvss', op: 'gte', value: 11 }] }])
    expect(result.success).toBe(false)
    const issue = result.error?.issues[0]
    expect([...(issue?.path ?? []), issue?.message].join(' ')).toBe('0 conditions 0 value value must be a number from 0 to 10')
    // A wrong field name fails the shape itself; the message still points at it.
    const badField = conditionsSchema.safeParse([{ match: 'any', conditions: [{ field: 'cvs', op: 'gte', value: 7 }] }])
    expect(badField.error?.issues[0]?.message).toMatch(/^conditions\.0\.field: /)
    const badMatch = conditionsSchema.safeParse([{ match: 'either', conditions: [leaf] }])
    expect(badMatch.error?.issues[0]?.message).toMatch(/^match: /)
  })

  it('keeps kind and verdict out of a watch\'s own conditions, at any depth', () => {
    const verdict = { field: 'verdict', op: 'eq', value: 'relevant' }
    expect(conditionsSchema.safeParse([verdict]).success).toBe(true)
    const nested = watchConditionsSchema.safeParse([{ match: 'any', conditions: [leaf, verdict] }])
    expect(nested.success).toBe(false)
    expect(nested.error?.issues[0]?.message).toContain('channel routes only')
    expect(conditionTreeProblem([{ field: 'kind', op: 'eq', value: 'kev' }], watchConditionLimits)).toContain('channel routes only')
  })

  it('reads stored trees without zod and drops a broken one', () => {
    const tree = [{ match: 'any', conditions: [leaf] }]
    expect(storedConditionTree(tree)).toEqual(tree)
    expect(storedConditionTree([{ match: 'maybe', conditions: [leaf] }])).toBeNull()
    expect(storedConditionTree([{ field: 'nope', op: 'eq' }])).toBeNull()
    expect(storedConditionTree('x')).toBeNull()
    expect(storedConditionTree([{ field: 'verdict', op: 'eq', value: 'relevant' }], watchConditionLimits)).toBeNull()
  })
})

describe('filtersToConditions with the watch\'s own conditions', () => {
  it('adds them as one group after the fixed filters, untouched by kevBypass', () => {
    const own: ConditionNode[] = [{ field: 'epss', op: 'gte', value: 0.1 }, { field: 'kev', op: 'eq', value: true }]
    const filters: WatchFilters = { ...defaultFilters, minCvss: 7, conditions: own, match: 'any' }
    expect(filtersToConditions(filters, { kev: true })).toEqual([{ match: 'any', conditions: own }])
    expect(filtersToConditions(filters, { kev: false })).toEqual([{ field: 'cvss', op: 'gte', value: 7 }, { match: 'any', conditions: own }])
  })
})
