import { describe, expect, it } from 'vitest'
import cs from '../../i18n/locales/cs.json'
import en from '../../i18n/locales/en.json'
import { featureInList, featureName, sameFeature } from '../../shared/aliases'
import { maxModuleLength, maxModules, mergeProfile, moduleListed, normalizeModules, osNames, profileFactIds, profileFacts, profileSize, storedProfile } from '../../shared/profile'
import { aiTriageSchema, profilePatchSchema, profileSchema, watchInputSchema } from '../../shared/validation'
import { aiTriageModes, defaultAiTriage, defaultFilters } from '../../shared/types'

const lookup = (tree: unknown, path: string) => path.split('.').reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], tree)

describe('the profile vocabulary', () => {
  it('has one zod field per fact, in both the full and the patch schema', () => {
    expect(Object.keys(profileSchema.shape).sort()).toEqual([...profileFactIds].sort())
    expect(Object.keys(profilePatchSchema.shape).sort()).toEqual([...profileFactIds].sort())
  })

  it('lists the facts an agent may set, each with a type and a description', () => {
    expect(profileFactIds).toEqual(['internet_facing', 'auth.sso', 'auth.vpn', 'admin_sso_only', 'os', 'modules', 'untrusted_shell_access', 'untrusted_users'])
    for (const fact of profileFacts) {
      expect(['boolean', 'os_list', 'module_list']).toContain(fact.type)
      expect(fact.description.length, fact.id).toBeGreaterThan(30)
    }
  })

  it('has a one line label and a hint in both languages for every fact and system', () => {
    const keys = [...profileFacts.flatMap(f => [f.labelKey, f.hintKey]), ...osNames.map(os => `profile.os.${os}`)]
    for (const [name, locale] of [['en', en], ['cs', cs]] as const) {
      for (const key of keys) {
        const text = lookup(locale, key)
        expect(typeof text, `${name} ${key}`).toBe('string')
        expect((text as string).trim().length, `${name} ${key}`).toBeGreaterThan(0)
      }
      for (const fact of profileFacts) {
        // Labels stay on one line in a half width column, hints go below the control.
        expect((lookup(locale, fact.labelKey) as string).length, `${name} ${fact.labelKey}`).toBeLessThanOrEqual(32)
      }
    }
  })

  it('has the editor strings in both languages', () => {
    const keys = ['profile.title', 'profile.countSet', 'profile.none', 'profile.help', 'profile.unset', 'profile.yes', 'profile.no',
      'watch.triageTitle', 'watch.triageHelp', 'watch.triageMode',
      ...aiTriageModes.flatMap(mode => [`watch.triage${mode[0]!.toUpperCase()}${mode.slice(1)}`, `watch.triageHint${mode[0]!.toUpperCase()}${mode.slice(1)}`])]
    for (const locale of [en, cs]) {
      for (const key of keys) expect(typeof lookup(locale, key), key).toBe('string')
    }
  })
})

describe('profileSchema', () => {
  it('accepts a partial profile and an empty one', () => {
    expect(profileSchema.parse({})).toEqual({})
    expect(profileSchema.parse({ 'internet_facing': true, 'auth.sso': false })).toEqual({ 'internet_facing': true, 'auth.sso': false })
  })

  it('refuses facts that are not in the vocabulary', () => {
    expect(profileSchema.safeParse({ internet_facing: true, runs_docker: true }).success).toBe(false)
    expect(profileSchema.safeParse({ auth: { sso: true } }).success).toBe(false)
  })

  it('refuses wrong types, null and unknown systems in a full profile', () => {
    expect(profileSchema.safeParse({ internet_facing: 'yes' }).success).toBe(false)
    expect(profileSchema.safeParse({ internet_facing: null }).success).toBe(false)
    expect(profileSchema.safeParse({ os: ['linux', 'amiga'] }).success).toBe(false)
    expect(profileSchema.safeParse({ os: 'linux' }).success).toBe(false)
    expect(profileSchema.safeParse({ modules: 'saml' }).success).toBe(false)
  })

  it('drops duplicate systems and normalizes modules', () => {
    expect(profileSchema.parse({ os: ['linux', 'linux', 'bsd'] }).os).toEqual(['linux', 'bsd'])
    expect(profileSchema.parse({ modules: [' SAML ', 'saml', 'mod_rewrite', 'Single-Sign-On', ''] }).modules).toEqual(['saml', 'mod rewrite', 'single sign on'])
  })

  it('caps the module list and the length of a module name', () => {
    expect(profileSchema.safeParse({ modules: Array.from({ length: maxModules + 1 }, (_, i) => `m${i}`) }).success).toBe(false)
    expect(profileSchema.safeParse({ modules: ['x'.repeat(maxModuleLength + 1)] }).success).toBe(false)
    expect(profileSchema.safeParse({ modules: Array.from({ length: maxModules }, (_, i) => `m${i}`) }).success).toBe(true)
  })
})

describe('profilePatchSchema and mergeProfile', () => {
  it('accepts null to forget a fact, and refuses unknown keys', () => {
    expect(profilePatchSchema.parse({ internet_facing: null, os: null }).internet_facing).toBeNull()
    expect(profilePatchSchema.safeParse({ nope: true }).success).toBe(false)
  })

  it('adds no keys on its own', () => {
    expect(profilePatchSchema.parse({})).toEqual({})
  })

  it('keeps what the patch leaves out', () => {
    expect(mergeProfile({ internet_facing: true, untrusted_users: false }, { 'auth.sso': true })).toEqual({ 'internet_facing': true, 'untrusted_users': false, 'auth.sso': true })
  })

  it('overwrites a fact and forgets one on null or an empty list', () => {
    const current = { internet_facing: true, os: ['linux' as const], modules: ['saml'] }
    expect(mergeProfile(current, { internet_facing: false })).toEqual({ ...current, internet_facing: false })
    expect(mergeProfile(current, { internet_facing: null, os: [] })).toEqual({ modules: ['saml'] })
    expect(mergeProfile(current, { modules: null })).toEqual({ internet_facing: true, os: ['linux'] })
  })

  it('does not touch a profile when there is no patch', () => {
    expect(mergeProfile({ internet_facing: true }, undefined)).toEqual({ internet_facing: true })
    expect(mergeProfile(undefined, undefined)).toEqual({})
  })
})

describe('storedProfile', () => {
  it('reads a stored profile and drops what does not fit', () => {
    expect(storedProfile({ internet_facing: true, untrusted_users: 'no', os: ['linux', 'amiga', 'linux'], modules: ['SAML', 3, 'saml'], extra: 1 }))
      .toEqual({ internet_facing: true, os: ['linux'], modules: ['saml'] })
  })

  it('treats anything that is not an object as an empty profile', () => {
    for (const raw of [null, undefined, 'x', 3, [], [{ internet_facing: true }]]) expect(storedProfile(raw)).toEqual({})
  })

  it('counts the facts that are stated', () => {
    expect(profileSize({})).toBe(0)
    expect(profileSize({ internet_facing: false, os: ['linux'], modules: ['saml'] })).toBe(3)
  })
})

describe('module matching', () => {
  it('normalizes the way both sides are compared', () => {
    expect(featureName('Single-Sign-On')).toBe('single sign on')
    expect(featureName('mod_rewrite')).toBe('mod rewrite')
    expect(normalizeModules([' SAML', 'saml ', 'LDAP/AD'])).toEqual(['saml', 'ldap ad'])
  })

  it('matches names that mean the same thing', () => {
    expect(sameFeature('saml', 'SAML')).toBe(true)
    expect(sameFeature('identity brokering', 'saml')).toBe(true)
    expect(sameFeature('SAML SSO', 'single sign-on')).toBe(true)
    expect(sameFeature('oidc', 'openid connect')).toBe(true)
    expect(sameFeature('active directory', 'ldap')).toBe(true)
    expect(sameFeature('mod_rewrite', 'url rewrite')).toBe(true)
    expect(sameFeature('saml identity provider login', 'saml')).toBe(true)
  })

  it('keeps unrelated names apart', () => {
    expect(sameFeature('saml', 'ldap')).toBe(false)
    expect(sameFeature('webdav', 'cgi')).toBe(false)
    expect(sameFeature('http2', 'http 3')).toBe(false)
    expect(sameFeature('', 'saml')).toBe(false)
    // Whole terms only: "ssl" is not inside "classloader".
    expect(sameFeature('classloader', 'ssl')).toBe(false)
  })

  it('finds a feature in a list of modules', () => {
    expect(featureInList('identity brokering', ['ldap', 'SAML'])).toBe(true)
    expect(featureInList('webdav', ['ldap', 'SAML'])).toBe(false)
    expect(featureInList('saml', [])).toBe(false)
    expect(moduleListed('saml', ['saml'])).toBe(true)
  })
})

describe('the watch input with a profile and a triage mode', () => {
  const base = { name: 'w', rules: [{ type: 'keyword', value: 'keycloak' }], filters: defaultFilters, mode: 'instant', digestHour: 7, channelIds: [] }

  it('leaves the profile and the triage mode out when the client does not send them', () => {
    const parsed = watchInputSchema.parse(base)
    expect(parsed.profile).toBeUndefined()
    expect(parsed.aiTriage).toBeUndefined()
  })

  it('accepts both and normalizes the profile', () => {
    const parsed = watchInputSchema.parse({ ...base, profile: { modules: ['SAML', 'saml'], untrusted_users: false }, aiTriage: 'downgrade' })
    expect(parsed.profile).toEqual({ modules: ['saml'], untrusted_users: false })
    expect(parsed.aiTriage).toBe('downgrade')
  })

  it('refuses a made-up profile fact or triage mode', () => {
    expect(watchInputSchema.safeParse({ ...base, profile: { runs_docker: true } }).success).toBe(false)
    expect(watchInputSchema.safeParse({ ...base, aiTriage: 'delete' }).success).toBe(false)
  })

  it('knows four triage modes and defaults to labelling', () => {
    expect([...aiTriageModes]).toEqual(['off', 'label', 'downgrade', 'suppress'])
    expect(defaultAiTriage).toBe('label')
    for (const mode of aiTriageModes) expect(aiTriageSchema.safeParse(mode).success).toBe(true)
  })
})
