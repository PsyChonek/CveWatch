import { describe, expect, it } from 'vitest'
import { nicknameIds, nicknamesFor } from '../../shared/nicknames'

describe('vulnerability nicknames', () => {
  it('finds NemesIIS whatever the case or spacing', () => {
    expect(nicknameIds('NemesIIS')).toEqual(['CVE-2026-142748'])
    expect(nicknameIds('  nemesiis ')).toEqual(['CVE-2026-142748'])
    expect(nicknameIds('Nemes IIS')).toEqual(['CVE-2026-142748'])
  })

  it('ignores hyphens in names like Log4Shell or regreSSHion', () => {
    expect(nicknameIds('log-4-shell')).toContain('CVE-2021-44228')
    expect(nicknameIds('RegreSSHion')).toEqual(['CVE-2024-6387'])
  })

  it('returns nothing for ordinary search terms', () => {
    expect(nicknameIds('iis')).toEqual([])
    expect(nicknameIds('')).toEqual([])
  })

  it('names a CVE by its nickname', () => {
    expect(nicknamesFor('CVE-2026-142748')).toEqual(['NemesIIS'])
    expect(nicknamesFor('cve-2026-142748')).toEqual(['NemesIIS'])
    expect(nicknamesFor('CVE-2020-0001')).toEqual([])
  })
})
