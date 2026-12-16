import { describe, expect, it } from 'vitest'
import { cvssColumns, parseCvssVector } from '../../shared/cvss'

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

describe('cvssColumns', () => {
  it('reads the base metrics of CVSS 3.1 and 3.0, with scope and no attack requirements', () => {
    expect(cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H')).toEqual({ av: 'N', ac: 'L', at: null, pr: 'N', ui: 'R', scope: 'C' })
    expect(cvssColumns('CVSS:3.0/AV:L/AC:H/PR:H/UI:N/S:U/C:N/I:N/A:L/E:U/RL:O')).toEqual({ av: 'L', ac: 'H', at: null, pr: 'H', ui: 'N', scope: 'U' })
  })

  it('reads CVSS 4.0 with attack requirements and no scope', () => {
    expect(cvssColumns('CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toEqual({ av: 'A', ac: 'L', at: 'P', pr: 'L', ui: 'A', scope: null })
  })

  it('does not mistake the v4 safety metric S: for a v3 scope, or the reverse', () => {
    expect(cvssColumns('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P').scope).toBeNull()
    expect(cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').at).toBeNull()
  })

  it('takes a value only from the version that defines it', () => {
    // R is a v3 user interaction value, P is a v4 one.
    expect(cvssColumns('CVSS:3.1/AV:N/AC:L/PR:N/UI:P/S:U/C:H/I:H/A:H').ui).toBeNull()
    expect(cvssColumns('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').ui).toBeNull()
  })

  it('keeps the metrics it can read when another one is broken', () => {
    expect(cvssColumns('CVSS:3.1/AV:N/AC:X/PR:N/UI:N')).toEqual({ av: 'N', ac: null, at: null, pr: 'N', ui: 'N', scope: null })
  })

  it('returns all nulls for CVSS 2, unknown versions and missing vectors', () => {
    const none = { av: null, ac: null, at: null, pr: null, ui: null, scope: null }
    expect(cvssColumns('AV:N/AC:L/Au:N/C:P/I:P/A:P')).toEqual(none)
    expect(cvssColumns('CVSS:5.0/AV:N')).toEqual(none)
    expect(cvssColumns('CVSS:3.1')).toEqual(none)
    expect(cvssColumns('')).toEqual(none)
    expect(cvssColumns(null)).toEqual(none)
    expect(cvssColumns(undefined)).toEqual(none)
  })
})
