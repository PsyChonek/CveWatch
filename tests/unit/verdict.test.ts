import { describe, expect, it } from 'vitest'
import cs from '../../i18n/locales/cs.json'
import en from '../../i18n/locales/en.json'
import { cvssColumns } from '../../shared/cvss'
import { attackPaths } from '../../shared/insight'
import type { InsightFields } from '../../shared/insight'
import { storedProfile } from '../../shared/profile'
import type { WatchProfile } from '../../shared/profile'
import type { MatchableCve } from '../../shared/types'
import { computeVerdict, verdictRuleIds } from '../../shared/verdict'
import type { VerdictInsight, VerdictRuleId } from '../../shared/verdict'

const vectors = {
  network: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
  networkNoPrivileges: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  adjacent: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  local: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
}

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
    cvssScore: 7.5,
    severity: 'HIGH',
    vector: cvssColumns(vectors.network),
    epss: null,
    kevAddedAt: null,
    ...over,
  }
}

function fields(over: Partial<InsightFields> = {}): InsightFields {
  return {
    summary: 'A flaw.',
    attack_path: 'network',
    local_only: null,
    requires_auth: null,
    requires_admin: null,
    requires_user_interaction: null,
    requires_non_default_config: null,
    requires_feature: [],
    component: '',
    ...over,
  }
}

function insight(over: Partial<InsightFields> = {}, conflict = false): VerdictInsight {
  return { fields: fields(over), conflict }
}

function verdictOf(opts: { cve?: Partial<MatchableCve>, insight?: VerdictInsight | null, profile?: WatchProfile } = {}) {
  return computeVerdict({
    cve: cve(opts.cve),
    insight: opts.insight === undefined ? insight() : opts.insight,
    profile: opts.profile ?? {},
  })
}

describe('computeVerdict: always deliver', () => {
  const hostile = insight({ attack_path: 'local', local_only: true, requires_feature: ['saml'], requires_admin: true })
  const hostileProfile: WatchProfile = { untrusted_shell_access: false, untrusted_users: false, internet_facing: false, admin_sso_only: true, modules: ['ldap'] }

  it('delivers KEV entries whatever else is known', () => {
    for (const input of [hostile, null, insight({}, true)]) {
      const r = verdictOf({ cve: { kevAddedAt: '2026-12-01', vector: cvssColumns(vectors.local) }, insight: input, profile: hostileProfile })
      expect(r).toMatchObject({ verdict: 'relevant', rule: 'always_deliver_kev' })
    }
  })

  it('delivers a critical CVE that is remote without privileges, whatever else is known', () => {
    const r = verdictOf({ cve: { cvssScore: 9.8, vector: cvssColumns(vectors.networkNoPrivileges) }, insight: hostile, profile: hostileProfile })
    expect(r).toMatchObject({ verdict: 'relevant', rule: 'always_deliver_critical_network', reasonParams: { score: 9.8 } })
  })

  it('holds the score line at 9.0 and needs both vector parts', () => {
    const critical = (over: Partial<MatchableCve>) => verdictOf({ cve: { vector: cvssColumns(vectors.networkNoPrivileges), cvssScore: 9, ...over }, insight: hostile, profile: hostileProfile }).rule
    expect(critical({})).toBe('always_deliver_critical_network')
    expect(critical({ cvssScore: 8.9 })).not.toBe('always_deliver_critical_network')
    expect(critical({ vector: cvssColumns(vectors.adjacent) })).not.toBe('always_deliver_critical_network')
    expect(critical({ vector: cvssColumns(vectors.network) })).not.toBe('always_deliver_critical_network')
  })

  it('does not treat a CVE without a score or a vector as critical and remote', () => {
    expect(verdictOf({ cve: { cvssScore: null, vector: cvssColumns(vectors.networkNoPrivileges) }, insight: null }).rule).toBe('no_insight')
    expect(verdictOf({ cve: { cvssScore: 9.8, vector: cvssColumns(null) }, insight: null }).rule).toBe('no_insight')
  })
})

describe('computeVerdict: fail open', () => {
  it('is unsure without an insight', () => {
    expect(verdictOf({ insight: null, profile: { untrusted_shell_access: false } })).toMatchObject({ verdict: 'unsure', rule: 'no_insight' })
  })

  it('is unsure when the stored flag says the insight conflicts', () => {
    const r = verdictOf({ insight: insight({ attack_path: 'local', local_only: true }, true), profile: { untrusted_shell_access: false } })
    expect(r).toMatchObject({ verdict: 'unsure', rule: 'insight_conflict' })
  })

  it('checks the insight against the vector again, since scores arrive later than insights', () => {
    const localText = insight({ attack_path: 'local', local_only: true })
    const remoteVector = verdictOf({ insight: localText, profile: { untrusted_shell_access: false } })
    expect(remoteVector.rule).toBe('insight_conflict')
    const networkText = insight({ attack_path: 'network' })
    const localVector = verdictOf({ cve: { vector: cvssColumns(vectors.local) }, insight: networkText, profile: { internet_facing: false, untrusted_users: false } })
    expect(localVector.rule).toBe('insight_conflict')
  })

  it('never rules anything out on an empty profile, whatever the insight says', () => {
    const flag = [null, true, false] as const
    const seen = new Set<string>()
    for (const attack_path of attackPaths) {
      for (const local_only of flag) {
        for (const requires_admin of flag) {
          for (const requires_user_interaction of flag) {
            for (const requires_feature of [[], ['saml']]) {
              const r = verdictOf({ insight: insight({ attack_path, local_only, requires_admin, requires_user_interaction, requires_feature }) })
              seen.add(r.rule)
              expect(r.verdict, JSON.stringify({ attack_path, local_only, requires_admin, requires_user_interaction, requires_feature })).not.toBe('not_relevant')
            }
          }
        }
      }
    }
    expect([...seen].sort()).toEqual(['insight_conflict', 'no_rule'])
  })

  it('never reads an unknown fact as a no', () => {
    const local = insight({ attack_path: 'local', local_only: true }, false)
    const localCve = { vector: cvssColumns(vectors.local) }
    expect(verdictOf({ cve: localCve, insight: local, profile: {} }).verdict).toBe('unsure')
    expect(verdictOf({ cve: localCve, insight: local, profile: { untrusted_shell_access: true } }).verdict).toBe('unsure')
    expect(verdictOf({ cve: localCve, insight: local, profile: { untrusted_shell_access: false } }).verdict).toBe('not_relevant')
  })

  it('ignores profile values that do not fit the vocabulary', () => {
    const junk = { untrusted_shell_access: 'no', modules: 'saml', os: ['amiga'], invented: true } as unknown as WatchProfile
    const r = verdictOf({ cve: { vector: cvssColumns(vectors.local) }, insight: insight({ attack_path: 'local', local_only: true }), profile: junk })
    expect(r.verdict).toBe('unsure')
  })
})

interface RuleCase {
  name: string
  rule: VerdictRuleId
  verdict: 'relevant' | 'not_relevant'
  fields: Partial<InsightFields>
  profile: WatchProfile
  usedFacts: string[]
  vector?: string
}

const ruleCases: RuleCase[] = [
  { name: 'local only and no untrusted shell access', rule: 'local_only', verdict: 'not_relevant', vector: vectors.local, fields: { attack_path: 'local', local_only: true }, profile: { untrusted_shell_access: false }, usedFacts: ['untrusted_shell_access'] },
  { name: 'a feature that is not in the listed modules', rule: 'feature_not_enabled', verdict: 'not_relevant', fields: { requires_feature: ['saml'] }, profile: { modules: ['ldap'] }, usedFacts: ['modules'] },
  { name: 'an admin account and admins only on SSO', rule: 'admin_sso_only', verdict: 'not_relevant', fields: { requires_admin: true }, profile: { admin_sso_only: true }, usedFacts: ['admin_sso_only'] },
  { name: 'user interaction and no untrusted users', rule: 'user_interaction_untrusted_users', verdict: 'not_relevant', fields: { requires_user_interaction: true }, profile: { untrusted_users: false }, usedFacts: ['untrusted_users'] },
  { name: 'network only and an internal service without untrusted users', rule: 'internal_network_only', verdict: 'not_relevant', fields: { attack_path: 'network' }, profile: { internet_facing: false, untrusted_users: false }, usedFacts: ['internet_facing', 'untrusted_users'] },
  { name: 'network and an internet facing service', rule: 'exposed_network', verdict: 'relevant', fields: { attack_path: 'network' }, profile: { internet_facing: true }, usedFacts: ['internet_facing'] },
  { name: 'network, internet facing and a listed feature', rule: 'exposed_network', verdict: 'relevant', fields: { requires_feature: ['saml'] }, profile: { internet_facing: true, modules: ['SAML'] }, usedFacts: ['internet_facing', 'modules'] },
]

describe('computeVerdict: one rule at a time', () => {
  it.each(ruleCases)('$rule: $name', (c) => {
    const r = verdictOf({ cve: { vector: cvssColumns(c.vector ?? vectors.network) }, insight: insight(c.fields), profile: c.profile })
    expect(r.verdict).toBe(c.verdict)
    expect(r.rule).toBe(c.rule)
    expect(r.facts).toEqual(c.usedFacts)
    expect(r.reasonKey).toBe(`verdict.reason.${c.rule}`)
    expect(r.reason.length).toBeGreaterThan(10)
  })

  it('names the features in the feature rule', () => {
    const r = verdictOf({ insight: insight({ requires_feature: ['saml', 'ldap'] }), profile: { modules: ['mod_rewrite'] } })
    expect(r.reasonParams).toEqual({ features: 'saml, ldap' })
    expect(r.reason).toContain('saml, ldap')
  })

  it('is unsure when no rule fits', () => {
    expect(verdictOf({})).toMatchObject({ verdict: 'unsure', rule: 'no_rule', facts: [] })
  })
})

describe('computeVerdict: the conditions of each rule', () => {
  it('needs a stated no for the rules that read a boolean fact', () => {
    const local = { cve: { vector: cvssColumns(vectors.local) }, insight: insight({ attack_path: 'local', local_only: true }) }
    expect(verdictOf({ ...local, profile: { untrusted_shell_access: true } }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_admin: true }), profile: { admin_sso_only: false } }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_user_interaction: true }), profile: { untrusted_users: true } }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight(), profile: { internet_facing: false } }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight(), profile: { untrusted_users: false } }).rule).toBe('no_rule')
  })

  it('does not rule out on a feature when the profile lists no modules', () => {
    expect(verdictOf({ insight: insight({ requires_feature: ['saml'] }), profile: {} }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_feature: ['saml'] }), profile: { modules: [] } }).rule).toBe('no_rule')
  })

  it('matches features by alias, not only by spelling', () => {
    const r = (feature: string, modules: string[]) => verdictOf({ insight: insight({ requires_feature: [feature] }), profile: { modules } }).rule
    expect(r('identity brokering', ['saml'])).toBe('no_rule')
    expect(r('single sign-on', ['SAML'])).toBe('no_rule')
    expect(r('mod_rewrite', ['mod rewrite'])).toBe('no_rule')
    expect(r('saml', ['ldap'])).toBe('feature_not_enabled')
    expect(r('webdav', ['mod rewrite', 'cgi'])).toBe('feature_not_enabled')
  })

  it('needs one listed feature out of several, not all', () => {
    const r = verdictOf({ insight: insight({ requires_feature: ['saml', 'ldap'] }), profile: { modules: ['ldap'] } })
    expect(r.rule).not.toBe('feature_not_enabled')
  })

  it('keeps the positive rule for unconditional flaws only', () => {
    const exposed: WatchProfile = { internet_facing: true }
    expect(verdictOf({ insight: insight({ requires_admin: true }), profile: exposed }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_non_default_config: true }), profile: exposed }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_feature: ['saml'] }), profile: exposed }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ requires_feature: ['saml'] }), profile: { ...exposed, modules: ['ldap'] } }).rule).toBe('feature_not_enabled')
    expect(verdictOf({ insight: insight({ attack_path: 'adjacent' }), cve: { vector: cvssColumns(vectors.adjacent) }, profile: exposed }).rule).toBe('no_rule')
    expect(verdictOf({ insight: insight({ attack_path: 'unknown' }), profile: exposed }).rule).toBe('no_rule')
  })
})

describe('computeVerdict: precedence', () => {
  interface Setup { fields: Partial<InsightFields>, profile: WatchProfile, vector?: string }
  const run = (setup: Setup) => verdictOf({ cve: { vector: cvssColumns(setup.vector ?? vectors.network) }, insight: insight(setup.fields), profile: setup.profile })

  // `both` satisfies two rules at once and the earlier one in verdictRuleIds must win;
  // `onlySecond` drops the first rule's condition and leaves the later rule to decide.
  const pairs: { first: VerdictRuleId, second: VerdictRuleId, both: Setup, onlySecond: Setup }[] = [
    {
      first: 'local_only',
      second: 'feature_not_enabled',
      both: { vector: vectors.local, fields: { attack_path: 'local', local_only: true, requires_feature: ['saml'] }, profile: { untrusted_shell_access: false, modules: ['ldap'] } },
      onlySecond: { vector: vectors.local, fields: { attack_path: 'local', local_only: true, requires_feature: ['saml'] }, profile: { untrusted_shell_access: true, modules: ['ldap'] } },
    },
    {
      first: 'feature_not_enabled',
      second: 'admin_sso_only',
      both: { fields: { requires_feature: ['saml'], requires_admin: true }, profile: { modules: ['ldap'], admin_sso_only: true } },
      onlySecond: { fields: { requires_feature: ['saml'], requires_admin: true }, profile: { modules: ['saml'], admin_sso_only: true } },
    },
    {
      first: 'admin_sso_only',
      second: 'user_interaction_untrusted_users',
      both: { fields: { requires_admin: true, requires_user_interaction: true }, profile: { admin_sso_only: true, untrusted_users: false } },
      onlySecond: { fields: { requires_admin: true, requires_user_interaction: true }, profile: { admin_sso_only: false, untrusted_users: false } },
    },
    {
      first: 'user_interaction_untrusted_users',
      second: 'internal_network_only',
      both: { fields: { requires_user_interaction: true }, profile: { untrusted_users: false, internet_facing: false } },
      onlySecond: { fields: { requires_user_interaction: false }, profile: { untrusted_users: false, internet_facing: false } },
    },
  ]

  it.each(pairs)('$first comes before $second', (p) => {
    expect(run(p.both).rule).toBe(p.first)
    expect(run(p.onlySecond).rule).toBe(p.second)
    expect(verdictRuleIds.indexOf(p.first)).toBeLessThan(verdictRuleIds.indexOf(p.second))
  })

  it('lets a negative rule beat the positive one', () => {
    const r = verdictOf({ insight: insight({ requires_user_interaction: true }), profile: { internet_facing: true, untrusted_users: false } })
    expect(r.rule).toBe('user_interaction_untrusted_users')
  })

  it('lets always-deliver beat every negative rule at once', () => {
    const everythingNo: WatchProfile = { untrusted_shell_access: false, untrusted_users: false, internet_facing: false, admin_sso_only: true, modules: ['ldap'] }
    const r = verdictOf({ cve: { kevAddedAt: '2026-12-01' }, insight: insight({ attack_path: 'local', local_only: true, requires_admin: true, requires_feature: ['saml'] }), profile: everythingNo })
    expect(r.rule).toBe('always_deliver_kev')
  })
})

describe('verdict rules and their texts', () => {
  const lookup = (tree: unknown, path: string) => path.split('.').reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], tree)

  it('has every rule in the order of the rule table, once', () => {
    expect(new Set(verdictRuleIds).size).toBe(verdictRuleIds.length)
    expect(verdictRuleIds[0]).toBe('always_deliver_kev')
    expect(verdictRuleIds.at(-1)).toBe('no_rule')
  })

  it.each(verdictRuleIds)('has a reason text in both languages for %s', (rule) => {
    for (const [name, locale] of [['en', en], ['cs', cs]] as const) {
      const text = lookup(locale, `verdict.reason.${rule}`)
      expect(typeof text, `${name} verdict.reason.${rule}`).toBe('string')
      expect((text as string).trim().length).toBeGreaterThan(0)
    }
  })

  it('has a label for each verdict in both languages', () => {
    for (const locale of [en, cs]) {
      for (const verdict of ['relevant', 'unsure', 'not_relevant']) {
        expect(typeof lookup(locale, `verdict.label.${verdict}`)).toBe('string')
        expect(typeof lookup(locale, `condition.value.verdict.${verdict}`)).toBe('string')
      }
      expect(typeof lookup(locale, 'condition.field.verdict')).toBe('string')
    }
  })

  it('uses only the placeholders the rules pass', () => {
    const placeholders: Partial<Record<VerdictRuleId, string[]>> = { always_deliver_critical_network: ['score'], feature_not_enabled: ['features'] }
    for (const locale of [en, cs]) {
      for (const rule of verdictRuleIds) {
        const text = lookup(locale, `verdict.reason.${rule}`) as string
        const found = [...text.matchAll(/\{(\w+)\}/g)].map(m => m[1])
        expect(found.sort(), rule).toEqual((placeholders[rule] ?? []).sort())
      }
    }
  })

  it('keeps stored profiles readable by the verdict', () => {
    expect(storedProfile({ untrusted_shell_access: false })).toEqual({ untrusted_shell_access: false })
  })
})
