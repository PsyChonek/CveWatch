import { describe, expect, it } from 'vitest'
import { buildHaystack, containsTerm, matchCve, matchRelease, parseCpe } from '../../server/utils/matcher'
import { defaultFilters } from '../../shared/types'
import type { MatchableCve, WatchFilters } from '../../shared/types'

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
  })

  it('honours kevOnly and exclude terms', () => {
    const rules = [{ type: 'product', product: '.net framework' } as const]
    expect(matchCve(rules, { ...defaultFilters, kevOnly: true }, nemesiis).matched).toBe(true)
    expect(matchCve([{ type: 'keyword', value: 'keycloak' }], { ...defaultFilters, kevOnly: true }, keycloak).matched).toBe(false)
    expect(matchCve([{ type: 'keyword', value: 'keycloak' }], { ...defaultFilters, exclude: ['red hat'] }, keycloak).matched).toBe(false)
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
