import { describe, expect, it } from 'vitest'
import { defaultFilters, normalizeFilters } from '../../shared/types'
import { alertFeedbackSchema, filtersSchema, ruleSchema, watchInputSchema } from '../../shared/validation'

describe('filtersSchema', () => {
  it('accepts the vector filters', () => {
    const parsed = filtersSchema.parse({ ...defaultFilters, networkOnly: true, noPrivileges: true, noUserInteraction: true })
    expect(parsed).toMatchObject({ networkOnly: true, noPrivileges: true, noUserInteraction: true })
  })

  it('defaults the vector filters to off for a client that does not send them', () => {
    const { networkOnly: _a, noPrivileges: _b, noUserInteraction: _c, ...old } = defaultFilters
    expect(filtersSchema.parse(old)).toEqual(defaultFilters)
  })

  it('rejects a vector filter that is not a boolean', () => {
    expect(filtersSchema.safeParse({ ...defaultFilters, networkOnly: 'yes' }).success).toBe(false)
  })
})

describe('normalizeFilters', () => {
  it('fills the keys a watch saved before they existed does not have', () => {
    const { networkOnly: _a, noPrivileges: _b, noUserInteraction: _c, ...old } = { ...defaultFilters, minCvss: 7 }
    expect(normalizeFilters(old)).toEqual({ ...defaultFilters, minCvss: 7 })
    expect(normalizeFilters(null)).toEqual(defaultFilters)
  })

  it('keeps valid stored conditions and drops a broken tree, which lets everything through', () => {
    const conditions = [{ match: 'any' as const, conditions: [{ field: 'kev' as const, op: 'eq' as const, value: true }] }]
    expect(normalizeFilters({ conditions, match: 'none' })).toMatchObject({ conditions, match: 'none' })
    expect(normalizeFilters({ conditions: [{ match: 'any', conditions: [] }], match: 'any' })).toMatchObject({ conditions: [], match: 'all' })
    expect(normalizeFilters({ conditions: 'x' as never })).toMatchObject({ conditions: [], match: 'all' })
  })
})

describe('alertFeedbackSchema', () => {
  it('takes correct, wrong, or null to take an answer back', () => {
    expect(alertFeedbackSchema.parse({ feedback: 'correct' })).toEqual({ feedback: 'correct' })
    expect(alertFeedbackSchema.parse({ feedback: 'wrong' })).toEqual({ feedback: 'wrong' })
    expect(alertFeedbackSchema.parse({ feedback: null })).toEqual({ feedback: null })
  })

  it('refuses anything else, and a body with no answer', () => {
    expect(alertFeedbackSchema.safeParse({ feedback: 'maybe' }).success).toBe(false)
    expect(alertFeedbackSchema.safeParse({}).success).toBe(false)
    expect(alertFeedbackSchema.safeParse({ feedback: 1 }).success).toBe(false)
  })
})

describe('ruleSchema versions', () => {
  it('accepts versions on product and package rules and trims them', () => {
    expect(ruleSchema.parse({ type: 'package', ecosystem: 'npm', name: 'lodash', versions: [' 4.17.20 ', '4.17.21'] }))
      .toEqual({ type: 'package', ecosystem: 'npm', name: 'lodash', versions: ['4.17.20', '4.17.21'] })
    expect(ruleSchema.parse({ type: 'product', product: 'keycloak', versions: ['26.4.1'] })).toMatchObject({ versions: ['26.4.1'] })
  })

  it('keeps versions optional, so old rules still validate', () => {
    expect(ruleSchema.safeParse({ type: 'package', ecosystem: 'npm', name: 'lodash' }).success).toBe(true)
    expect(ruleSchema.safeParse({ type: 'product', vendor: '', product: 'keycloak' }).success).toBe(true)
  })

  it('limits how many versions a rule can list and how long each one is', () => {
    const rule = (versions: string[]) => ({ type: 'package', ecosystem: 'npm', name: 'lodash', versions })
    expect(ruleSchema.safeParse(rule(Array.from({ length: 21 }, (_, i) => `1.${i}.0`))).success).toBe(false)
    expect(ruleSchema.safeParse(rule(['x'.repeat(65)])).success).toBe(false)
    expect(ruleSchema.safeParse(rule([''])).success).toBe(false)
  })

  it('refuses tags, wildcards and ranges, which never filter anything', () => {
    const rule = (versions: string[]) => ({ type: 'package', ecosystem: 'npm', name: 'lodash', versions })
    for (const bad of ['latest', 'lts', '24.x', '24.*', '*', '^4.17.0', '~4.17', '>=4']) {
      const result = ruleSchema.safeParse(rule(['4.17.20', bad]))
      expect(result.success, bad).toBe(false)
      expect(result.error?.issues[0]?.message).toContain('not a tag, wildcard or range')
    }
    expect(ruleSchema.safeParse({ type: 'product', product: 'keycloak', versions: ['26.x'] }).success).toBe(false)
  })

  it('still accepts a short version, which simply never rules a CVE out', () => {
    expect(ruleSchema.safeParse({ type: 'package', ecosystem: 'npm', name: 'lodash', versions: ['4', '4.17'] }).success).toBe(true)
  })

  it('ignores versions on keyword and repo rules', () => {
    expect(ruleSchema.parse({ type: 'keyword', value: 'keycloak', versions: ['1.0'] })).toEqual({ type: 'keyword', value: 'keycloak' })
  })
})

describe('watchInputSchema', () => {
  it('takes a whole watch with versions and vector filters', () => {
    const parsed = watchInputSchema.parse({
      name: 'API',
      rules: [{ type: 'package', ecosystem: 'maven', name: 'org.keycloak:keycloak-services', versions: ['26.4.1'] }],
      filters: { ...defaultFilters, networkOnly: true },
      mode: 'instant',
      digestHour: 7,
      channelIds: [],
    })
    expect(parsed.rules[0]).toMatchObject({ versions: ['26.4.1'] })
    expect(parsed.filters.networkOnly).toBe(true)
  })
})
