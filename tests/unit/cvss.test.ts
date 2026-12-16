import { describe, expect, it } from 'vitest'
import { parseCvssVector } from '../../shared/cvss'

describe('parseCvssVector', () => {
  it('reads the base metrics of a CVSS 3.1 vector in canonical order', () => {
    const v = parseCvssVector('CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N')!
    expect(v.version).toBe('3.1')
    expect(v.metrics.map(m => `${m.key}:${m.value}`)).toEqual(['AV:N', 'AC:H', 'PR:L', 'UI:N', 'S:U', 'C:N', 'I:L', 'A:N'])
  })

  it('ranks each value from least to most risky', () => {
    const v = parseCvssVector('CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N')!
    const av = v.metrics.find(m => m.key === 'AV')!
    expect([av.rank, av.levels]).toEqual([3, 4])
    const ac = v.metrics.find(m => m.key === 'AC')!
    expect([ac.rank, ac.levels]).toEqual([0, 2])
  })

  it('ignores temporal and environmental metrics', () => {
    const v = parseCvssVector('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C')!
    expect(v.version).toBe('3.0')
    expect(v.metrics).toHaveLength(8)
  })

  it('reads CVSS 4.0 base metrics, including the subsequent-system impact', () => {
    const v = parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N/E:A')!
    expect(v.version).toBe('4.0')
    expect(v.metrics.map(m => m.key)).toEqual(['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'])
    expect(v.metrics.find(m => m.key === 'UI')).toMatchObject({ value: 'P', rank: 1, levels: 3 })
  })

  it('returns null for unknown versions, missing base metrics and bad values', () => {
    expect(parseCvssVector('AV:N/AC:L/Au:N/C:P/I:P/A:P')).toBeNull()
    expect(parseCvssVector('CVSS:3.1/AV:N/AC:L')).toBeNull()
    expect(parseCvssVector('CVSS:3.1/AV:X/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N')).toBeNull()
    expect(parseCvssVector(null)).toBeNull()
  })
})
