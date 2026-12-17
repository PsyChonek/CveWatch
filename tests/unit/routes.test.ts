import { describe, expect, it } from 'vitest'
import type { Condition, ConditionNode } from '../../shared/conditions'
import { cvssColumns } from '../../shared/cvss'
import { completeConditions, matchFor, routeAllows, storedConditions, storedMatch } from '../../shared/routes'
import type { MatchableCve } from '../../shared/types'
import { watchInputSchema } from '../../shared/validation'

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
    cvssScore: 9.8,
    severity: 'CRITICAL',
    vector: cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
    epss: 0.3,
    kevAddedAt: null,
    ...over,
  }
}

const urgent: Condition[] = [{ field: 'severity', op: 'gte', value: 'high' }, { field: 'attackVector', op: 'eq', value: 'network' }]

describe('routeAllows', () => {
  it('lets everything through with no conditions', () => {
    expect(routeAllows([], { kind: 'cve', cve: cve() })).toBe(true)
    expect(routeAllows([], { kind: 'release' })).toBe(true)
  })

  it('ANDs the conditions on a CVE', () => {
    expect(routeAllows(urgent, { kind: 'cve', cve: cve() })).toBe(true)
    expect(routeAllows(urgent, { kind: 'cve', cve: cve({ severity: 'MEDIUM', cvssScore: 5 }) })).toBe(false)
    expect(routeAllows(urgent, { kind: 'cve', cve: cve({ vector: cvssColumns('CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') }) })).toBe(false)
  })

  it('fails open on a CVE that lacks the data', () => {
    expect(routeAllows(urgent, { kind: 'cve', cve: cve({ severity: null, vector: cvssColumns(null) }) })).toBe(true)
  })

  it('routes on the verdict of the watch, and passes until one is computed', () => {
    const skipNotRelevant: Condition[] = [{ field: 'verdict', op: 'neq', value: 'not_relevant' }]
    expect(routeAllows(skipNotRelevant, { kind: 'cve', cve: cve(), verdict: 'not_relevant' })).toBe(false)
    expect(routeAllows(skipNotRelevant, { kind: 'cve', cve: cve(), verdict: 'unsure' })).toBe(true)
    expect(routeAllows(skipNotRelevant, { kind: 'cve', cve: cve(), verdict: null })).toBe(true)
    expect(routeAllows(skipNotRelevant, { kind: 'cve', cve: cve() })).toBe(true)
    expect(routeAllows([{ field: 'verdict', op: 'eq', value: 'relevant' }], { kind: 'kev', cve: cve(), verdict: 'unsure' })).toBe(false)
  })

  it('with match "any" sends an alert that meets one condition', () => {
    const mediumNetwork = cve({ severity: 'MEDIUM', cvssScore: 5 })
    const highLocal = cve({ vector: cvssColumns('CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') })
    const lowLocal = cve({ severity: 'LOW', cvssScore: 2, vector: cvssColumns('CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N') })
    expect(routeAllows(urgent, { kind: 'cve', cve: mediumNetwork }, 'any')).toBe(true)
    expect(routeAllows(urgent, { kind: 'cve', cve: highLocal }, 'any')).toBe(true)
    expect(routeAllows(urgent, { kind: 'cve', cve: lowLocal }, 'any')).toBe(false)
    expect(routeAllows(urgent, { kind: 'cve', cve: mediumNetwork }, 'all')).toBe(false)
    expect(routeAllows(urgent, { kind: 'cve', cve: mediumNetwork })).toBe(false)
  })

  it('with match "any" a KEV or a relevant verdict can each send the alert', () => {
    const either: Condition[] = [{ field: 'kev', op: 'eq', value: true }, { field: 'verdict', op: 'eq', value: 'relevant' }]
    expect(routeAllows(either, { kind: 'kev', cve: cve({ kevAddedAt: '2026-12-01' }), verdict: 'unsure' }, 'any')).toBe(true)
    expect(routeAllows(either, { kind: 'cve', cve: cve(), verdict: 'relevant' }, 'any')).toBe(true)
    expect(routeAllows(either, { kind: 'cve', cve: cve(), verdict: 'not_relevant' }, 'any')).toBe(false)
    // No verdict yet passes the verdict condition, so "any" lets it through.
    expect(routeAllows(either, { kind: 'cve', cve: cve(), verdict: null }, 'any')).toBe(true)
  })

  it('with match "any" a release passes unless every `kind` condition rules it out and nothing else applies', () => {
    const onlyKev: Condition[] = [{ field: 'kind', op: 'eq', value: 'kev' }]
    expect(routeAllows(onlyKev, { kind: 'release' }, 'any')).toBe(false)
    // A CVE field cannot be judged on a release, so it counts as met: a route never hides what it cannot judge.
    expect(routeAllows([...onlyKev, ...urgent], { kind: 'release' }, 'any')).toBe(true)
    expect(routeAllows([...onlyKev, ...urgent], { kind: 'release' }, 'all')).toBe(false)
  })

  it('tells a new CVE from a KEV addition with the kind field', () => {
    const kevOnly: Condition[] = [{ field: 'kind', op: 'eq', value: 'kev' }]
    expect(routeAllows(kevOnly, { kind: 'kev', cve: cve() })).toBe(true)
    expect(routeAllows(kevOnly, { kind: 'cve', cve: cve() })).toBe(false)
  })

  it('keeps one CVE\'s facts apart for different alert kinds', () => {
    const shared = cve()
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'kev' }], { kind: 'kev', cve: shared })).toBe(true)
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'kev' }], { kind: 'cve', cve: shared })).toBe(false)
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'cve' }], { kind: 'cve', cve: shared })).toBe(true)
  })

  it('ignores CVE fields on a release and lets only `kind` decide', () => {
    expect(routeAllows(urgent, { kind: 'release' })).toBe(true)
    expect(routeAllows([{ field: 'kev', op: 'eq', value: true }], { kind: 'release' })).toBe(true)
    expect(routeAllows([{ field: 'kind', op: 'notIn', value: ['release'] }], { kind: 'release' })).toBe(false)
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'release' }, ...urgent], { kind: 'release' })).toBe(true)
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'cve' }], { kind: 'release' })).toBe(false)
  })
})

describe('storedMatch', () => {
  it('reads any and all, and takes everything else as all so old rows keep their meaning', () => {
    expect(storedMatch('any')).toBe('any')
    expect(storedMatch('all')).toBe('all')
    expect(storedMatch('none')).toBe('none')
    expect(storedMatch(null)).toBe('all')
    expect(storedMatch(undefined)).toBe('all')
    expect(storedMatch('some')).toBe('all')
  })
})

describe('storedConditions', () => {
  it('reads a valid stored list', () => {
    expect(storedConditions(urgent)).toEqual(urgent)
    expect(storedConditions([])).toEqual([])
  })

  it('treats a list that no longer validates as no route, so the alert still goes out', () => {
    expect(storedConditions([{ field: 'removedField', op: 'eq', value: 'x' }])).toEqual([])
    expect(storedConditions([{ field: 'kev', op: 'gte', value: true }])).toEqual([])
    expect(storedConditions('garbage')).toEqual([])
    expect(storedConditions(null)).toEqual([])
    expect(routeAllows(storedConditions([{ field: 'removedField', op: 'eq', value: 'x' }]), { kind: 'cve', cve: cve() })).toBe(true)
  })
})

describe('watchInputSchema routes', () => {
  const [a, b] = ['2c0a8d5e-3f55-4a0d-9d0a-7a6f4f0f6c11', '5b1f9a60-1c7e-4e0b-8d5c-0f6a9b7c1d22']
  const base = {
    name: 'API',
    rules: [{ type: 'keyword', value: 'keycloak' }],
    filters: { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true },
    mode: 'instant',
    digestHour: 7,
  }

  it('defaults to no routes, so an old client keeps working', () => {
    const parsed = watchInputSchema.parse({ ...base, channelIds: [a] })
    expect(parsed.routes).toEqual([])
  })

  it('takes a match on a route and defaults it to all', () => {
    const route = (extra: object) => watchInputSchema.parse({ ...base, channelIds: [a], routes: [{ channelId: a, conditions: urgent, ...extra }] }).routes[0]!
    expect(route({}).match).toBe('all')
    expect(route({ match: 'any' }).match).toBe('any')
    expect(watchInputSchema.safeParse({ ...base, channelIds: [a], routes: [{ channelId: a, match: 'maybe' }] }).success).toBe(false)
  })

  it('takes a route per linked channel', () => {
    const parsed = watchInputSchema.parse({ ...base, channelIds: [a, b], routes: [{ channelId: a, conditions: urgent, template: '{{id}}' }] })
    expect(parsed.routes).toEqual([{ channelId: a, conditions: urgent, match: 'all', template: '{{id}}' }])
  })

  it('refuses a route for a channel the watch does not use', () => {
    expect(watchInputSchema.safeParse({ ...base, channelIds: [a], routes: [{ channelId: b }] }).success).toBe(false)
  })

  it('refuses two routes for one channel', () => {
    expect(watchInputSchema.safeParse({ ...base, channelIds: [a], routes: [{ channelId: a }, { channelId: a }] }).success).toBe(false)
  })

  it('refuses a bad condition or template in a route', () => {
    expect(watchInputSchema.safeParse({ ...base, channelIds: [a], routes: [{ channelId: a, conditions: [{ field: 'cvss', op: 'gte', value: 11 }] }] }).success).toBe(false)
    expect(watchInputSchema.safeParse({ ...base, channelIds: [a], routes: [{ channelId: a, template: '{{nope}}' }] }).success).toBe(false)
  })
})

describe('routes with groups', () => {
  const kev: Condition = { field: 'kev', op: 'eq', value: true }
  const epss10: Condition = { field: 'epss', op: 'gte', value: 0.1 }
  const exploited: ConditionNode[] = [{ match: 'any', conditions: [kev, epss10] }, { field: 'severity', op: 'gte', value: 'high' }]

  it('sends what one branch of an "or" group lets through', () => {
    expect(routeAllows(exploited, { kind: 'cve', cve: cve({ epss: 0.02, kevAddedAt: new Date() }) })).toBe(true)
    expect(routeAllows(exploited, { kind: 'cve', cve: cve({ epss: 0.4 }) })).toBe(true)
    expect(routeAllows(exploited, { kind: 'cve', cve: cve({ epss: 0.02 }) })).toBe(false)
  })

  it('keeps releases out only through kind, inside groups too', () => {
    expect(routeAllows(exploited, { kind: 'release' })).toBe(true)
    expect(routeAllows([{ match: 'none', conditions: [{ field: 'kind', op: 'eq', value: 'release' }] }], { kind: 'release' })).toBe(false)
    expect(routeAllows([{ field: 'kind', op: 'eq', value: 'release' }], { kind: 'release' }, 'none')).toBe(false)
    // "not KEV" cannot be judged on a release, so it does not hold it back.
    expect(routeAllows([kev], { kind: 'release' }, 'none')).toBe(true)
  })

  it('stores a group route and reads it back', () => {
    expect(storedConditions(exploited)).toEqual(exploited)
    expect(storedConditions([{ match: 'any', conditions: [] }])).toEqual([])
  })
})

describe('completeConditions and matchFor', () => {
  it('drops unfinished rows and the groups they leave empty', () => {
    const unfinished: Condition = { field: 'product', op: 'contains', value: '' }
    const tree: ConditionNode[] = [unfinished, { match: 'any', conditions: [unfinished] }, { match: 'none', conditions: [urgent[0]!, unfinished] }]
    expect(completeConditions(tree)).toEqual([{ match: 'none', conditions: [urgent[0]] }])
  })

  it('stores "none" for one entry, but "any" only for two or more', () => {
    expect(matchFor(urgent.slice(0, 1), 'none')).toBe('none')
    expect(matchFor(urgent.slice(0, 1), 'any')).toBe('all')
    expect(matchFor(urgent, 'any')).toBe('any')
    expect(matchFor([], 'none')).toBe('all')
  })
})
