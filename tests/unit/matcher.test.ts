import { describe, expect, it } from 'vitest'
import { buildHaystack, containsTerm, matchCve, matchRelease, parseCpe, passesFilters } from '../../server/utils/matcher'
import { cvssColumns } from '../../shared/cvss'
import { defaultFilters } from '../../shared/types'
import type { AffectedEntry, MatchableCve, PackageRef, WatchFilters, WatchRule } from '../../shared/types'

function cve(partial: Partial<MatchableCve>): MatchableCve {
  const base = {
    id: 'CVE-2026-0001',
    title: null,
    description: '',
    affected: [],
    cpes: [],
    packages: [],
    references: [],
    cvssScore: null,
    severity: null,
    vector: { av: null, ac: null, at: null, pr: null, ui: null, scope: null },
    epss: null,
    kevAddedAt: null,
    ...partial,
  }
  return { ...base, haystack: partial.haystack ?? buildHaystack(base) }
}

// The two records CVE Alert missed, reduced to the fields that matter.
const nemesiis = cve({
  id: 'CVE-2026-142748',
  title: '.NET Framework Remote Code Execution Vulnerability',
  affected: [{ vendor: 'Microsoft', product: 'Microsoft .NET Framework 4.8.1' }],
  cpes: ['cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*'],
  cvssScore: 9.8,
  kevAddedAt: '2026-12-09',
})
const keycloak = cve({
  id: 'CVE-2026-127227',
  title: 'Keycloak: account takeover via reusable post-broker login completion state',
  description: 'A flaw was found in Keycloak.',
  affected: [{ vendor: 'Red Hat', product: 'Red Hat build of Keycloak 26.4' }],
  references: [{ url: 'https://github.com/keycloak/keycloak/security/advisories/GHSA-xxxx' }],
  cvssScore: 9.6,
})

describe('containsTerm', () => {
  it('matches whole terms only', () => {
    expect(containsTerm('microsoft iis 10', 'iis')).toBe(true)
    expect(containsTerm('kiis radio', 'iis')).toBe(false)
    expect(containsTerm('microsoft .net framework 4.8', '.NET Framework')).toBe(true)
    expect(containsTerm('asp.net core', 'asp.net')).toBe(true)
  })
})

describe('parseCpe', () => {
  it('reads vendor and product from both CPE formats', () => {
    expect(parseCpe('cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*')).toEqual({ vendor: 'microsoft', product: '.net framework' })
    expect(parseCpe('cpe:/a:redhat:build_keycloak:26.4::el9')).toEqual({ vendor: 'redhat', product: 'build keycloak' })
    expect(parseCpe('nonsense')).toBeNull()
  })
})

describe('matchCve', () => {
  it('catches NemesIIS through the .NET Framework alias, not through "IIS"', () => {
    expect(matchCve([{ type: 'keyword', value: 'iis' }], defaultFilters, nemesiis).matched).toBe(false)
    expect(matchCve([{ type: 'product', vendor: 'microsoft', product: '.net framework' }], defaultFilters, nemesiis).matched).toBe(true)
    expect(matchCve([{ type: 'product', vendor: 'microsoft', product: 'windows server' }], defaultFilters, nemesiis).matched).toBe(true)
  })

  it('leaves out product names with an exclude term, but keeps the CVE through its other entries', () => {
    const net = (rule: WatchRule) => [rule]
    const runtimeOnly: WatchRule = { type: 'product', vendor: 'microsoft', product: '.net', exclude: ['framework'] }
    expect(matchCve(net({ type: 'product', vendor: 'microsoft', product: '.net' }), defaultFilters, nemesiis).matched).toBe(true)
    expect(matchCve(net(runtimeOnly), defaultFilters, nemesiis).matched).toBe(false)
    const both = cve({ affected: [
      { vendor: 'Microsoft', product: 'Microsoft .NET Framework 4.8', versions: [] },
      { vendor: 'Microsoft', product: '.NET 10.0 installed on Linux', versions: [] },
    ] })
    expect(matchCve(net(runtimeOnly), defaultFilters, both)).toEqual({ matched: true, by: 'product microsoft / .net (not framework)' })
    // A CPE counts the same way.
    expect(matchCve(net(runtimeOnly), defaultFilters, cve({ cpes: ['cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*'] })).matched).toBe(false)
    expect(matchCve(net(runtimeOnly), defaultFilters, cve({ cpes: ['cpe:2.3:a:microsoft:.net:10.0.0:*:*:*:*:*:*:*'] })).matched).toBe(true)
  })

  it('catches the Red Hat filed Keycloak CVE by keyword and by repo reference', () => {
    expect(matchCve([{ type: 'keyword', value: 'keycloak' }], defaultFilters, keycloak)).toEqual({ matched: true, by: 'keyword "keycloak"' })
    expect(matchCve([{ type: 'repo', value: 'keycloak/keycloak' }], defaultFilters, keycloak).matched).toBe(true)
    expect(matchCve([{ type: 'repo', value: 'keycloak/keycloak-ui' }], defaultFilters, keycloak).matched).toBe(false)
  })

  it('matches packages by ecosystem and exact name', () => {
    const lodash = cve({ packages: [{ ecosystem: 'npm', name: 'lodash' }] })
    expect(matchCve([{ type: 'package', ecosystem: 'npm', name: 'Lodash' }], defaultFilters, lodash).matched).toBe(true)
    expect(matchCve([{ type: 'package', ecosystem: 'pip', name: 'lodash' }], defaultFilters, lodash).matched).toBe(false)
    expect(matchCve([{ type: 'package', ecosystem: 'npm', name: 'lodash.merge' }], defaultFilters, lodash).matched).toBe(false)
  })

  it('applies score filters, keeping unscored CVEs only when asked', () => {
    const rules = [{ type: 'keyword', value: 'keycloak' } as const]
    const f = (over: Partial<WatchFilters>) => ({ ...defaultFilters, ...over })
    expect(matchCve(rules, f({ minCvss: 9 }), keycloak).matched).toBe(true)
    expect(matchCve(rules, f({ minCvss: 9.7 }), keycloak).matched).toBe(false)
    const unscored = cve({ description: 'keycloak bug' })
    expect(matchCve(rules, f({ minCvss: 7, includeUnscored: true }), unscored).matched).toBe(true)
    expect(matchCve(rules, f({ minCvss: 7, includeUnscored: false }), unscored).matched).toBe(false)
  })

  it('lets a missing EPSS pass and filters on a known one', () => {
    const rules = [{ type: 'keyword', value: 'keycloak' } as const]
    expect(matchCve(rules, { ...defaultFilters, minEpss: 0.1 }, keycloak).matched).toBe(true)
    expect(matchCve(rules, { ...defaultFilters, minEpss: 0.1 }, { ...keycloak, epss: 0.01 }).matched).toBe(false)
    expect(matchCve(rules, { ...defaultFilters, minEpss: 0.1, includeUnscoredEpss: false }, keycloak).matched).toBe(false)
  })

  // CVE-2024-38474 (Apache httpd) is in KEV with an EPSS of 2.45%: a 10% minimum dropped it.
  it('lets an actively exploited CVE skip the score minimums unless kevBypass is off', () => {
    const rules = [{ type: 'keyword', value: 'keycloak' } as const]
    const exploited = { ...keycloak, epss: 0.0245, cvssScore: 5.3, kevAddedAt: '2026-12-16' }
    const strict = { ...defaultFilters, minEpss: 0.1, minCvss: 7 }
    expect(matchCve(rules, strict, exploited).matched).toBe(true)
    expect(matchCve(rules, strict, { ...exploited, kevAddedAt: null }).matched).toBe(false)
    expect(matchCve(rules, { ...strict, kevBypass: false }, exploited).matched).toBe(false)
    // Watches saved before the filter existed get the default.
    const { kevBypass: _omit, ...stored } = strict
    expect(matchCve(rules, stored as WatchFilters, exploited).matched).toBe(true)
  })

  it('honours kevOnly and exclude terms', () => {
    const rules = [{ type: 'product', product: '.net framework' } as const]
    expect(matchCve(rules, { ...defaultFilters, kevOnly: true }, nemesiis).matched).toBe(true)
    expect(matchCve([{ type: 'keyword', value: 'keycloak' }], { ...defaultFilters, kevOnly: true }, keycloak).matched).toBe(false)
    expect(matchCve([{ type: 'keyword', value: 'keycloak' }], { ...defaultFilters, exclude: ['red hat'] }, keycloak).matched).toBe(false)
  })
})

const vector = (v: string) => cvssColumns(v)
const network = vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
const localAdmin = vector('CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H')

describe('vector filters', () => {
  const rules: WatchRule[] = [{ type: 'keyword', value: 'widget' }]
  const bug = (v: ReturnType<typeof cvssColumns>) => cve({ description: 'widget bug', cvssScore: 7.5, vector: v })
  const f = (over: Partial<WatchFilters>): WatchFilters => ({ ...defaultFilters, ...over })

  it('lets everything through when the filters are off', () => {
    expect(matchCve(rules, defaultFilters, bug(localAdmin)).matched).toBe(true)
  })

  it('networkOnly drops anything not reachable over the network', () => {
    expect(matchCve(rules, f({ networkOnly: true }), bug(network)).matched).toBe(true)
    expect(matchCve(rules, f({ networkOnly: true }), bug(localAdmin)).matched).toBe(false)
    expect(matchCve(rules, f({ networkOnly: true }), bug(vector('CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))).matched).toBe(false)
  })

  it('noPrivileges and noUserInteraction check their own metric', () => {
    const lowPrivilege = vector('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')
    const clickNeeded = vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H')
    expect(matchCve(rules, f({ noPrivileges: true }), bug(lowPrivilege)).matched).toBe(false)
    expect(matchCve(rules, f({ noPrivileges: true }), bug(clickNeeded)).matched).toBe(true)
    expect(matchCve(rules, f({ noUserInteraction: true }), bug(clickNeeded)).matched).toBe(false)
    expect(matchCve(rules, f({ noUserInteraction: true }), bug(lowPrivilege)).matched).toBe(true)
  })

  it('reads CVSS 4 user interaction: passive and active both need a user', () => {
    const v4 = (ui: string) => vector(`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:${ui}/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`)
    expect(matchCve(rules, f({ noUserInteraction: true }), bug(v4('N'))).matched).toBe(true)
    expect(matchCve(rules, f({ noUserInteraction: true }), bug(v4('P'))).matched).toBe(false)
    expect(matchCve(rules, f({ noUserInteraction: true }), bug(v4('A'))).matched).toBe(false)
  })

  it('lets a CVE with no vector, or a vector without that metric, through every vector filter', () => {
    const all = f({ networkOnly: true, noPrivileges: true, noUserInteraction: true })
    expect(matchCve(rules, all, bug(vector(''))).matched).toBe(true)
    expect(matchCve(rules, all, bug(vector('CVSS:3.1/AV:N'))).matched).toBe(true)
    expect(matchCve(rules, all, bug(vector('AV:L/AC:L/Au:N/C:P/I:P/A:P'))).matched).toBe(true)
    expect(matchCve(rules, f({ networkOnly: true }), bug(vector('CVSS:3.1/AC:L/PR:N/UI:N'))).matched).toBe(true)
  })

  it('combines with the score filters', () => {
    expect(matchCve(rules, f({ networkOnly: true, minCvss: 9 }), bug(network)).matched).toBe(false)
    expect(matchCve(rules, f({ networkOnly: true, minCvss: 7 }), bug(network)).matched).toBe(true)
  })

  it('works on a watch saved before the vector filters existed', () => {
    const old = { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true } as WatchFilters
    expect(matchCve(rules, old, bug(localAdmin)).matched).toBe(true)
    expect(passesFilters(bug(localAdmin), old)).toBe(true)
  })
})

describe('version-aware package rules', () => {
  const lodash = (refs: PackageRef[], affected: AffectedEntry[] = []) => cve({ description: 'lodash prototype pollution', packages: refs, affected })
  const range = (vulnerableRange?: string): PackageRef => ({ ecosystem: 'npm', name: 'lodash', vulnerableRange, patched: '4.17.21' })
  const rule = (versions?: string[]): WatchRule[] => [{ type: 'package', ecosystem: 'npm', name: 'lodash', versions }]
  const matched = (versions: string[] | undefined, c: MatchableCve) => matchCve(rule(versions), defaultFilters, c).matched

  it('alerts when no versions are listed', () => {
    expect(matched(undefined, lodash([range('< 4.17.21')]))).toBe(true)
    expect(matched([], lodash([range('< 4.17.21')]))).toBe(true)
  })

  it('drops the CVE when the range excludes the listed version', () => {
    expect(matched(['4.17.21'], lodash([range('< 4.17.21')]))).toBe(false)
    expect(matched(['4.17.20'], lodash([range('< 4.17.21')]))).toBe(true)
    expect(matched(['5.0.0'], lodash([range('>= 1.0.0, < 4.17.21')]))).toBe(false)
  })

  it('alerts when any one listed version is affected', () => {
    expect(matched(['4.17.21', '4.17.20'], lodash([range('< 4.17.21')]))).toBe(true)
    expect(matched(['4.17.21', '5.0.0'], lodash([range('< 4.17.21')]))).toBe(false)
  })

  it('treats a package listed twice as the union of its ranges', () => {
    const refs = [range('>= 1.0.0, < 1.2.0'), range('>= 2.0.0, < 2.1.0')]
    expect(matched(['1.5.0'], lodash(refs))).toBe(false)
    expect(matched(['2.0.5'], lodash(refs))).toBe(true)
    expect(matched(['1.1.0'], lodash(refs))).toBe(true)
  })

  it('alerts whenever the range data is missing, odd or unsupported', () => {
    expect(matched(['9.9.9'], lodash([range(undefined)]))).toBe(true)
    expect(matched(['9.9.9'], lodash([range('all versions')]))).toBe(true)
    expect(matched(['latest'], lodash([range('< 4.17.21')]))).toBe(true)
    expect(matched(['9.9.9'], lodash([range('< 4.17.21'), range(undefined)]))).toBe(true)
    const action: WatchRule[] = [{ type: 'package', ecosystem: 'actions', name: 'actions/checkout', versions: ['3.0.0'] }]
    const checkout = cve({ packages: [{ ecosystem: 'actions', name: 'actions/checkout', vulnerableRange: '< 2.0.0' }] })
    expect(matchCve(action, defaultFilters, checkout).matched).toBe(true)
  })

  it('keeps the alert for a listed version that is only a release line or a tag', () => {
    // The range starts at 24.2.0, so a bare "24" read as 24.0.0 would drop it.
    const late = lodash([range('>= 24.2.0, < 24.4.0')])
    expect(matched(['24'], late)).toBe(true)
    expect(matched(['24.1'], late)).toBe(true)
    expect(matched(['24.x'], late)).toBe(true)
    expect(matched(['lts'], late)).toBe(true)
    expect(matched(['24.1.0'], late)).toBe(false)
    // One exact version that is out does not hide a second one that is only a line.
    expect(matched(['24.1.0', '24'], late)).toBe(true)
  })

  it('uses the ecosystem comparator, not semver for everything', () => {
    const maven: WatchRule[] = [{ type: 'package', ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core', versions: ['2.17.1'] }]
    const log4j = (r: string) => cve({ packages: [{ ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core', vulnerableRange: r }] })
    expect(matchCve(maven, defaultFilters, log4j('>= 2.0-beta9, < 2.17.1')).matched).toBe(false)
    expect(matchCve(maven, defaultFilters, log4j('>= 2.0-beta9, < 2.17.2')).matched).toBe(true)
    const pip: WatchRule[] = [{ type: 'package', ecosystem: 'pip', name: 'requests', versions: ['2.31.0'] }]
    const requests = (r: string) => cve({ packages: [{ ecosystem: 'pip', name: 'requests', vulnerableRange: r }] })
    expect(matchCve(pip, defaultFilters, requests('< 2.32.0')).matched).toBe(true)
    expect(matchCve(pip, defaultFilters, requests('< 2.31.0')).matched).toBe(false)
  })

  it('uses CVE List ranges only for semver versions of a record that says the rest is unaffected', () => {
    const entry = (over: Partial<AffectedEntry>): AffectedEntry => ({
      vendor: 'lodash', product: 'lodash', packageName: 'lodash',
      ranges: [{ fixed: '4.17.21', versionType: 'semver', status: 'affected' }],
      defaultStatus: 'unaffected',
      ...over,
    })
    const withRef = (e: AffectedEntry) => lodash([{ ecosystem: 'npm', name: 'lodash' }], [e])
    expect(matched(['4.17.21'], withRef(entry({})))).toBe(false)
    expect(matched(['4.17.20'], withRef(entry({})))).toBe(true)
    expect(matched(['4.17.21'], withRef(entry({ defaultStatus: 'unknown' })))).toBe(true)
    expect(matched(['4.17.21'], withRef(entry({ ranges: [{ fixed: '4.17.21', versionType: 'custom', status: 'affected' }] })))).toBe(true)
    expect(matched(['4.17.21'], withRef(entry({ ranges: undefined })))).toBe(true)
  })

  it('needs both sources to agree before it drops a CVE', () => {
    const entry: AffectedEntry = {
      vendor: 'lodash', product: 'lodash', packageName: 'lodash',
      ranges: [{ fixed: '4.17.22', versionType: 'semver', status: 'affected' }],
      defaultStatus: 'unaffected',
    }
    // GHSA says fixed in 4.17.21, the CVE record says 4.17.22: the version in between alerts.
    expect(matched(['4.17.21'], lodash([range('< 4.17.21')], [entry]))).toBe(true)
    expect(matched(['4.17.22'], lodash([range('< 4.17.21')], [entry]))).toBe(false)
  })

  it('falls through to another rule that still matches', () => {
    const rules: WatchRule[] = [{ type: 'package', ecosystem: 'npm', name: 'lodash', versions: ['4.17.21'] }, { type: 'keyword', value: 'prototype pollution' }]
    expect(matchCve(rules, defaultFilters, lodash([range('< 4.17.21')]))).toEqual({ matched: true, by: 'keyword "prototype pollution"' })
  })
})

describe('version-aware product rules', () => {
  const apache = (over: Partial<AffectedEntry> = {}) => cve({
    affected: [{
      vendor: 'Apache Software Foundation',
      product: 'Apache HTTP Server',
      ranges: [{ fixed: '2.4.58', versionType: 'semver', status: 'affected' }],
      defaultStatus: 'unaffected',
      ...over,
    }],
  })
  const rule = (versions?: string[], vendor?: string): WatchRule[] => [{ type: 'product', vendor, product: 'http server', versions }]
  const matched = (versions: string[] | undefined, c: MatchableCve, vendor?: string) => matchCve(rule(versions, vendor), defaultFilters, c).matched

  it('drops the CVE only when the record clearly excludes the listed version', () => {
    expect(matched(undefined, apache())).toBe(true)
    expect(matched(['2.4.58'], apache())).toBe(false)
    expect(matched(['2.4.50'], apache())).toBe(true)
    expect(matched(['2.4.58', '2.4.50'], apache())).toBe(true)
    expect(matched(['2.4.58'], apache(), 'apache')).toBe(false)
  })

  it('alerts when the record does not declare the rest unaffected, or has no ranges', () => {
    expect(matched(['2.4.58'], apache({ defaultStatus: 'unknown' }))).toBe(true)
    expect(matched(['2.4.58'], apache({ defaultStatus: undefined }))).toBe(true)
    expect(matched(['2.4.58'], apache({ ranges: undefined }))).toBe(true)
    expect(matched(['2.4.58'], apache({ ranges: [{ fixed: '2.4.58', versionType: 'custom', status: 'affected' }] }))).toBe(true)
    expect(matched(['not a version'], apache())).toBe(true)
  })

  it('keeps the alert for a listed version that is only a release line', () => {
    const late = apache({ ranges: [{ introduced: '2.4.10', fixed: '2.4.58', versionType: 'semver', status: 'affected' }] })
    expect(matched(['2'], late)).toBe(true)
    expect(matched(['2.4'], late)).toBe(true)
    expect(matched(['2.4.x'], late)).toBe(true)
    expect(matched(['2.4.5'], late)).toBe(false)
  })

  it('alerts when the product matched only through a CPE', () => {
    const viaCpe = cve({ affected: [], cpes: ['cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*'] })
    expect(matched(['2.4.58'], viaCpe)).toBe(true)
  })

  it('does not let a second product entry hide behind the first', () => {
    const two = cve({
      affected: [
        { vendor: 'Apache', product: 'Apache HTTP Server', ranges: [{ fixed: '2.4.58', versionType: 'semver', status: 'affected' }], defaultStatus: 'unaffected' },
        { vendor: 'Apache', product: 'Apache HTTP Server Bundle' },
      ],
    })
    expect(matched(['2.4.58'], two)).toBe(true)
  })

  it('drops the CVE when every matching entry excludes the version', () => {
    const two = cve({
      affected: [
        { vendor: 'Apache', product: 'Apache HTTP Server', ranges: [{ fixed: '2.4.58', versionType: 'semver', status: 'affected' }], defaultStatus: 'unaffected' },
        { vendor: 'Apache', product: 'Apache HTTP Server Bundle', ranges: [{ fixed: '2.4.57', versionType: 'semver', status: 'affected' }], defaultStatus: 'unaffected' },
      ],
    })
    expect(matched(['2.4.58'], two)).toBe(false)
    expect(matched(['2.4.57'], two)).toBe(true)
  })
})

describe('matchRelease', () => {
  const release = { repo: 'keycloak/keycloak', tag: '26.8.3', title: '26.8.3', summary: '', cveIds: ['CVE-2026-127227'] }
  it('matches repo rules case-insensitively and respects the release toggle', () => {
    expect(matchRelease([{ type: 'repo', value: 'Keycloak/Keycloak' }], defaultFilters, release).matched).toBe(true)
    expect(matchRelease([{ type: 'repo', value: 'keycloak/keycloak' }], { ...defaultFilters, notifyReleases: false }, release).matched).toBe(false)
    expect(matchRelease([{ type: 'keyword', value: 'keycloak' }], defaultFilters, release).matched).toBe(false)
  })
})

describe('a watch\'s own conditions', () => {
  const rules: WatchRule[] = [{ type: 'keyword', value: 'keycloak' }]
  const record = (over: Partial<MatchableCve>): MatchableCve => ({
    id: 'CVE-2026-0002',
    title: 'Keycloak admin console flaw',
    description: 'The admin console allows privilege escalation.',
    haystack: 'keycloak admin console flaw \n the admin console allows privilege escalation',
    affected: [],
    cpes: [],
    packages: [],
    references: [],
    cvssScore: 6.5,
    severity: 'MEDIUM',
    vector: cvssColumns('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'),
    epss: 0.02,
    kevAddedAt: null,
    ...over,
  })
  // "10% EPSS or actively exploited", written as conditions instead of filters.
  const exploited = { ...defaultFilters, conditions: [{ field: 'epss' as const, op: 'gte' as const, value: 0.1 }, { field: 'kev' as const, op: 'eq' as const, value: true }], match: 'any' as const }

  it('alerts when one branch of an "or" holds', () => {
    expect(matchCve(rules, exploited, record({})).matched).toBe(false)
    expect(matchCve(rules, exploited, record({ epss: 0.2 })).matched).toBe(true)
    expect(matchCve(rules, exploited, record({ kevAddedAt: new Date() })).matched).toBe(true)
  })

  it('narrows a noisy keyword with a text condition', () => {
    const narrowed = { ...defaultFilters, conditions: [{ field: 'text' as const, op: 'contains' as const, value: 'admin console' }] }
    expect(matchCve(rules, narrowed, record({})).matched).toBe(true)
    expect(matchCve(rules, narrowed, record({ haystack: 'keycloak token leak' })).matched).toBe(false)
  })

  it('drops stored conditions that no longer validate, so the watch still alerts', () => {
    const broken = { ...defaultFilters, conditions: [{ field: 'verdict', op: 'eq', value: 'relevant' }] } as unknown as WatchFilters
    expect(matchCve(rules, broken, record({})).matched).toBe(true)
  })

  it('leaves release alerts alone', () => {
    const release = { repo: 'keycloak/keycloak', tag: '26.0.1', name: null, body: '', publishedAt: new Date() } as unknown as Parameters<typeof matchRelease>[2]
    expect(matchRelease([{ type: 'repo', value: 'keycloak/keycloak' }], exploited, release).matched).toBe(true)
  })
})
