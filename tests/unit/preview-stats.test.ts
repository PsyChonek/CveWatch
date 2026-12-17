import { describe, expect, it } from 'vitest'
import { buildHaystack } from '../../server/utils/matcher'
import { keywordStats } from '../../server/utils/preview-stats'
import type { AffectedEntry, MatchableCve } from '../../shared/types'

function cve(id: string, description: string, affected: AffectedEntry[]): MatchableCve {
  const base = { id, title: null, description, affected, cpes: [], packages: [], references: [], cvssScore: null, severity: null, vector: { av: null, ac: null, at: null, pr: null, ui: null, scope: null }, epss: null, kevAddedAt: null }
  return { ...base, haystack: buildHaystack(base) }
}

// The noise from the feedback: "keycloak" matched Quarkus and WildFly CVEs that only
// mention Keycloak, next to the real Keycloak ones.
const matched = [
  cve('CVE-1', 'Keycloak admin console XSS', [{ vendor: 'Red Hat', product: 'Keycloak' }]),
  cve('CVE-2', 'Keycloak token leak', [{ vendor: 'Red Hat', product: 'Red Hat build of Keycloak' }]),
  cve('CVE-3', 'Quarkus OIDC with Keycloak', [{ vendor: 'Red Hat', product: 'Quarkus' }]),
  cve('CVE-4', 'WildFly Elytron used by Keycloak', [{ vendor: 'wildfly', product: 'wildfly' }]),
  cve('CVE-5', 'Netty, as bundled with keycloak', [{ vendor: 'netty', product: 'netty' }, { vendor: 'n/a', product: 'n/a' }]),
]

describe('keywordStats', () => {
  it('counts the matches of a keyword per vendor and suggests the product rule', () => {
    const [stats] = keywordStats([{ type: 'keyword', value: 'keycloak' }], matched)
    expect(stats).toMatchObject({ keyword: 'keycloak', matches: 5, vendorCount: 3 })
    expect(stats!.vendors).toEqual([{ vendor: 'red hat', matches: 3 }, { vendor: 'netty', matches: 1 }, { vendor: 'wildfly', matches: 1 }])
    expect(stats!.suggestion).toEqual({ rule: { type: 'product', vendor: 'red hat', product: 'keycloak' }, matches: 2 })
  })

  it('suggests nothing when the product rule would keep every match, and skips other rule types', () => {
    const own = matched.slice(0, 2)
    expect(keywordStats([{ type: 'keyword', value: 'keycloak' }], own)[0]!.suggestion).toBeUndefined()
    expect(keywordStats([{ type: 'product', product: 'keycloak' }, { type: 'keyword', value: 'nginx' }], matched)).toEqual([])
  })
})
