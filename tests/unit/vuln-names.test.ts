import { describe, expect, it } from 'vitest'
import { nameKey, parseNamedVulns } from '../../shared/vuln-names'

const entry = (cve: string, alias: string, relation: string | null = null) => ({ cve, alias, cve_link_relation: relation })

describe('nameKey', () => {
  it('keeps only lower-case letters and digits', () => {
    expect(nameKey('NemesIIS')).toBe('nemesiis')
    expect(nameKey(' nemes iis ')).toBe('nemesiis')
    expect(nameKey('CitrixBleed 2')).toBe('citrixbleed2')
  })
})

describe('parseNamedVulns', () => {
  it('maps names to CVE ids and drops technique-level links', () => {
    const rows = parseNamedVulns({
      cve_entries: [
        entry('CVE-2026-142748', 'NemesIIS'),
        entry('CVE-2021-44228', 'Log4Shell'),
        entry('CVE-2018-1002200', 'Zip Slip', 'instance_of_technique'),
        entry('cve-2014-0160', 'Heartbleed', 'same_issue'),
      ],
    })
    expect(rows).toEqual([
      { cveId: 'CVE-2026-142748', name: 'NemesIIS', key: 'nemesiis' },
      { cveId: 'CVE-2021-44228', name: 'Log4Shell', key: 'log4shell' },
      { cveId: 'CVE-2014-0160', name: 'Heartbleed', key: 'heartbleed' },
    ])
  })

  it('splits names listed together and removes duplicates', () => {
    const rows = parseNamedVulns({
      cve_entries: [
        entry('CVE-2020-0796', 'SMBGhost / CoronaBlue'),
        entry('CVE-2020-0796', 'SMBGhost'),
      ],
    })
    expect(rows.map(r => r.name)).toEqual(['SMBGhost', 'CoronaBlue'])
  })

  it('skips malformed ids, empty and oversized names', () => {
    const rows = parseNamedVulns({
      cve_entries: [
        entry('GHSA-xxxx', 'Nope'),
        entry('CVE-2020-1472', '  '),
        entry('CVE-2020-1472', 'x'.repeat(81)),
        entry('CVE-2020-1472', 'Zerologon'),
      ],
    })
    expect(rows).toEqual([{ cveId: 'CVE-2020-1472', name: 'Zerologon', key: 'zerologon' }])
  })

  it('rejects a payload without the entry list', () => {
    expect(() => parseNamedVulns({ entries: [] })).toThrow()
  })
})
