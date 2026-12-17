import { describe, expect, it } from 'vitest'
import { mcpTools } from '../../shared/mcp'
import { buildOpenApi } from '../../shared/openapi'
import { mergeProfile } from '../../shared/profile'
import { defaultFilters } from '../../shared/types'
import { watchPreviewInputSchema } from '../../shared/validation'

const rules = [{ type: 'keyword', value: 'keycloak' }]

describe('watchPreviewInputSchema', () => {
  it('is the plain preview with an optional profile and triage mode', () => {
    expect(watchPreviewInputSchema.parse({ rules, filters: defaultFilters })).toMatchObject({ days: 30 })
    const parsed = watchPreviewInputSchema.parse({ rules, filters: defaultFilters, profile: { internet_facing: true, modules: ['SAML'] }, aiTriage: 'suppress' })
    expect(parsed.profile).toEqual({ internet_facing: true, modules: ['saml'] })
    expect(parsed.aiTriage).toBe('suppress')
  })

  it('takes null and an empty list as "unknown", like upsert_watch', () => {
    const parsed = watchPreviewInputSchema.parse({ rules, filters: defaultFilters, profile: { internet_facing: null, modules: [] } })
    expect(parsed.profile).toEqual({ internet_facing: null, modules: [] })
    // The preview applies it as a patch on an empty profile, which drops both.
    expect(mergeProfile({}, parsed.profile)).toEqual({})
  })

  it('refuses a fact that does not exist, a wrong type and an unknown mode', () => {
    for (const extra of [{ profile: { made_up: true } }, { profile: { internet_facing: 'yes' } }, { aiTriage: 'block' }]) {
      expect(watchPreviewInputSchema.safeParse({ rules, filters: defaultFilters, ...extra }).success, JSON.stringify(extra)).toBe(false)
    }
  })
})

describe('preview_watch input', () => {
  const input = mcpTools.preview_watch.input
  const base = { rules }

  it('takes the profile patch and the mode that upsert_watch takes', () => {
    const parsed = input.parse({ ...base, profile: { untrusted_shell_access: false, internet_facing: null }, aiTriage: 'downgrade' })
    expect(parsed.profile).toEqual({ untrusted_shell_access: false, internet_facing: null })
    expect(parsed.aiTriage).toBe('downgrade')
    expect(input.parse(base)).not.toHaveProperty('profile')
    expect(input.parse(base)).not.toHaveProperty('aiTriage')
  })

  it('refuses what upsert_watch refuses', () => {
    expect(input.safeParse({ ...base, profile: { made_up: true } }).success).toBe(false)
    expect(input.safeParse({ ...base, aiTriage: 'block' }).success).toBe(false)
  })

  it('tells an agent what the verdict means and that no model is called', () => {
    expect(mcpTools.preview_watch.description).toContain('never called')
    expect(mcpTools.preview_watch.description).toContain('`delivery`')
  })
})

describe('the OpenAPI preview', () => {
  const doc = buildOpenApi('https://cve.example') as { components: { schemas: Record<string, { properties?: Record<string, unknown> }> } }

  it('documents the profile and triage mode of the request and the verdict of each match', () => {
    expect(Object.keys(doc.components.schemas.PreviewInput!.properties!)).toEqual(expect.arrayContaining(['rules', 'filters', 'days', 'profile', 'aiTriage']))
    const preview = doc.components.schemas.Preview!.properties as Record<string, { items?: { properties: Record<string, unknown> } }>
    expect(Object.keys(preview.items!.items!.properties)).toEqual(expect.arrayContaining(['verdict', 'delivery']))
    expect(preview.triage).toBeDefined()
  })
})
