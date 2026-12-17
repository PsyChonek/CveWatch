import { describe, expect, it } from 'vitest'
import { compareVersions, isExactVersion, isFloatingVersion, schemeForEcosystem } from '../../shared/version-schemes'
import type { VersionScheme } from '../../shared/version-schemes'
import { allOut, entryContains, parseVulnerableRange, rangeContains } from '../../shared/versions'

// Every version must sort strictly after the one before it, and the reverse
// comparison must agree.
function expectAscending(scheme: VersionScheme, versions: string[]) {
  for (let i = 0; i < versions.length; i++) {
    for (let j = i + 1; j < versions.length; j++) {
      expect(compareVersions(scheme, versions[i]!, versions[j]!), `${versions[i]} < ${versions[j]}`).toBe(-1)
      expect(compareVersions(scheme, versions[j]!, versions[i]!), `${versions[j]} > ${versions[i]}`).toBe(1)
    }
  }
}

function expectEqual(scheme: VersionScheme, a: string, b: string) {
  expect(compareVersions(scheme, a, b), `${a} = ${b}`).toBe(0)
  expect(compareVersions(scheme, b, a), `${b} = ${a}`).toBe(0)
}

describe('semver (npm, Go, Cargo)', () => {
  it('orders the example chain from the semver spec', () => {
    expectAscending('npm', ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.1.0', '2.0.0'])
  })

  it('compares numbers as numbers', () => {
    expectAscending('npm', ['1.2.3', '1.2.10', '1.10.0', '10.0.0'])
  })

  it('ignores a v prefix and build metadata, and fills missing parts with zero', () => {
    expectEqual('npm', 'v1.2.3', '1.2.3')
    expectEqual('npm', '1.0.0+build.5', '1.0.0')
    expectEqual('npm', '1.2', '1.2.0')
    expectEqual('rust', '1', '1.0.0')
  })

  it('reads Go pseudo-versions and +incompatible', () => {
    expectAscending('go', ['v0.0.0-20210101000000-abcdef123456', 'v0.1.0', 'v1.0.0', 'v2.0.0+incompatible'])
    expectEqual('go', 'v2.0.0+incompatible', 'v2.0.0')
  })

  it('returns null for anything that is not a version', () => {
    expect(compareVersions('npm', 'latest', '1.0.0')).toBeNull()
    expect(compareVersions('npm', '1.0.0', 'x.y')).toBeNull()
    expect(compareVersions('npm', '', '1.0.0')).toBeNull()
    expect(compareVersions('npm', '1.2.3.4', '1.0.0')).toBeNull()
    expect(compareVersions('rust', '1.0.0-', '1.0.0')).toBeNull()
    expect(compareVersions('npm', '99999999999999999999.0.0', '1.0.0')).toBeNull()
  })
})

describe('NuGet', () => {
  it('compares four-part versions, with a missing part meaning zero', () => {
    expectAscending('nuget', ['1.2.3.4', '1.2.3.10', '1.3', '2.0'])
    expectEqual('nuget', '1.0', '1.0.0.0')
  })

  it('treats pre-release labels as case-insensitive and older than the release', () => {
    expectEqual('nuget', '1.0.0-BETA', '1.0.0-beta')
    expectAscending('nuget', ['1.0.0-alpha', '1.0.0-beta', '1.0.0-beta.2', '1.0.0'])
  })

  it('rejects five-part versions', () => {
    expect(compareVersions('nuget', '1.2.3.4.5', '1.0')).toBeNull()
  })
})

describe('Maven', () => {
  it('orders the qualifier list of the Maven ComparableVersion test suite', () => {
    expectAscending('maven', [
      '1-alpha2snapshot', '1-alpha2', '1-alpha-123', '1-beta-2', '1-beta123', '1-m2', '1-m11', '1-rc', '1-cr2',
      '1-rc123', '1-SNAPSHOT', '1', '1-sp', '1-sp2', '1-sp123', '1-abc', '1-def', '1-pom-1', '1-1-snapshot',
      '1-1', '1-2', '1-123',
    ])
  })

  it('treats trailing zeros and release markers as nothing', () => {
    expectEqual('maven', '1.0', '1')
    expectEqual('maven', '1.0.0.RELEASE', '1.0.0')
    expectEqual('maven', '1-ga', '1')
    expectEqual('maven', '1.0-FINAL', '1')
  })

  it('orders ordinary release lines', () => {
    expectAscending('maven', ['2.9.10', '2.9.10.1', '2.9.10.8', '2.10', '2.17.1', '3.0'])
    expectAscending('maven', ['1.0-alpha1', '1.0-beta1', '1.0-rc1', '1.0-SNAPSHOT', '1.0', '1.0.1'])
  })

  it('returns null for an empty version', () => {
    expect(compareVersions('maven', '', '1.0')).toBeNull()
  })
})

describe('PyPI (PEP 440)', () => {
  it('orders dev, pre, final and post releases', () => {
    expectAscending('pip', ['1.0.dev0', '1.0a1.dev1', '1.0a1', '1.0b1', '1.0rc1', '1.0', '1.0.post1', '1.0.post2', '1.1'])
  })

  it('normalizes spellings', () => {
    expectEqual('pip', '1.0', '1.0.0')
    expectEqual('pip', '1.0c1', '1.0rc1')
    expectEqual('pip', '1.0-alpha.1', '1.0a1')
    expectEqual('pip', '1.0-1', '1.0.post1')
    expectEqual('pip', 'v2.0', '2.0')
  })

  it('puts an epoch above everything and a local label above the plain release', () => {
    expectAscending('pip', ['1.9', '2.0', '1!0.1'])
    expectAscending('pip', ['1.0', '1.0+abc', '1.0+abc.1', '1.0+abd'])
  })

  it('returns null for text that is not a PEP 440 version', () => {
    expect(compareVersions('pip', 'not a version', '1.0')).toBeNull()
    expect(compareVersions('pip', '1.0.x', '1.0')).toBeNull()
  })
})

describe('RubyGems', () => {
  it('compares segment by segment and ignores trailing zeros', () => {
    expectAscending('rubygems', ['1.2.9', '1.2.10', '1.10', '2.0'])
    expectEqual('rubygems', '1.0', '1')
    expectEqual('rubygems', '1.0.0', '1')
  })

  it('sorts a pre-release before its release', () => {
    expectAscending('rubygems', ['1.0.0.pre', '1.0.0.rc1', '1.0.0'])
    expectAscending('rubygems', ['1.0.a', '1.0.b', '1.0'])
    expect(compareVersions('rubygems', '1.0.0-beta1', '1.0.0')).toBe(-1)
  })

  it('returns null for text that is not a gem version', () => {
    expect(compareVersions('rubygems', 'v1', '1.0')).toBeNull()
    expect(compareVersions('rubygems', '', '1.0')).toBeNull()
  })
})

describe('Composer', () => {
  it('orders numbers, then stability, then the modifier number', () => {
    expectAscending('composer', ['1.0.0-dev', '1.0.0-alpha1', '1.0.0-beta1', '1.0.0-beta2', '1.0.0-RC1', '1.0.0', '1.0.0-patch1', '1.0.1'])
    expectAscending('composer', ['1.2.3', '1.2.10', '1.10.0'])
  })

  it('ignores a v prefix and fills missing parts with zero', () => {
    expectEqual('composer', 'v1.0', '1.0.0')
  })

  it('returns null for branch names and wildcards', () => {
    expect(compareVersions('composer', 'dev-master', '1.0')).toBeNull()
    expect(compareVersions('composer', '1.x-dev', '1.0')).toBeNull()
  })
})

describe('schemeForEcosystem', () => {
  it('has a comparator for the eight supported ecosystems only', () => {
    for (const e of ['npm', 'nuget', 'maven', 'pip', 'go', 'rubygems', 'composer', 'rust']) expect(schemeForEcosystem(e)).not.toBeNull()
    for (const e of ['actions', 'pub', 'swift', 'erlang', 'other']) expect(schemeForEcosystem(e)).toBeNull()
  })
})

describe('parseVulnerableRange', () => {
  it('reads comma separated clauses', () => {
    expect(parseVulnerableRange('>= 1.0.0, < 1.2.3')).toEqual([{ op: '>=', version: '1.0.0' }, { op: '<', version: '1.2.3' }])
    expect(parseVulnerableRange('<4.17.21')).toEqual([{ op: '<', version: '4.17.21' }])
    expect(parseVulnerableRange('= 2.0')).toEqual([{ op: '=', version: '2.0' }])
  })

  it('returns null for anything else', () => {
    expect(parseVulnerableRange('')).toBeNull()
    expect(parseVulnerableRange('1.2.3')).toBeNull()
    expect(parseVulnerableRange('>= 1.0.0 < 2.0.0')).toBeNull()
    expect(parseVulnerableRange('all versions')).toBeNull()
  })
})

describe('rangeContains', () => {
  it('applies every clause of a range', () => {
    expect(rangeContains('npm', '>= 1.0.0, < 1.2.3', '1.2.2')).toBe('in')
    expect(rangeContains('npm', '>= 1.0.0, < 1.2.3', '1.2.3')).toBe('out')
    expect(rangeContains('npm', '>= 1.0.0, < 1.2.3', '0.9.9')).toBe('out')
    expect(rangeContains('npm', '<= 2.0.0', '2.0.0')).toBe('in')
    expect(rangeContains('npm', '> 2.0.0', '2.0.0')).toBe('out')
    expect(rangeContains('npm', '= 2.0.0', '2.0.0')).toBe('in')
    expect(rangeContains('npm', '>= 0', '0.0.1')).toBe('in')
  })

  it('works in each supported ecosystem', () => {
    expect(rangeContains('npm', '< 4.17.21', '4.17.20')).toBe('in')
    expect(rangeContains('maven', '>= 2.0, < 2.17.1', '2.14.1')).toBe('in')
    expect(rangeContains('maven', '>= 2.0, < 2.17.1', '2.17.1')).toBe('out')
    expect(rangeContains('pip', '>= 2.0, < 2.31.0', '2.30.0')).toBe('in')
    expect(rangeContains('pip', '< 2.31.0', '2.31.0.post1')).toBe('out')
    expect(rangeContains('nuget', '< 13.0.1', '12.0.3')).toBe('in')
    expect(rangeContains('nuget', '< 13.0.1', '13.0.1')).toBe('out')
    expect(rangeContains('go', '< 1.2.3', 'v1.2.2')).toBe('in')
    expect(rangeContains('go', '< 1.2.3', 'v1.2.3')).toBe('out')
    expect(rangeContains('rust', '>= 0.5.0, < 0.5.7', '0.5.6')).toBe('in')
    expect(rangeContains('rust', '>= 0.5.0, < 0.5.7', '0.6.0')).toBe('out')
    expect(rangeContains('rubygems', '< 7.0.4', '7.0.3')).toBe('in')
    expect(rangeContains('rubygems', '< 7.0.4', '7.0.4')).toBe('out')
    expect(rangeContains('composer', '< 2.5.1', '2.5.0')).toBe('in')
    expect(rangeContains('composer', '< 2.5.1', 'v2.5.1')).toBe('out')
  })

  it('answers unknown when it cannot decide', () => {
    expect(rangeContains('npm', undefined, '1.0.0')).toBe('unknown')
    expect(rangeContains('npm', 'all versions', '1.0.0')).toBe('unknown')
    expect(rangeContains('npm', '< 2.0.0', 'latest')).toBe('unknown')
    expect(rangeContains('npm', '>= 1.0.0, < banana', '1.5.0')).toBe('unknown')
    expect(rangeContains('actions', '< 2.0.0', '1.0.0')).toBe('unknown')
    expect(rangeContains('swift', '< 2.0.0', '1.0.0')).toBe('unknown')
  })
})

describe('entryContains', () => {
  const apache = {
    defaultStatus: 'unaffected' as const,
    ranges: [{ fixed: '2.4.58', versionType: 'semver', status: 'affected' as const }],
  }

  it('says out only for a record that declares everything else unaffected', () => {
    expect(entryContains(apache, '2.4.57')).toBe('in')
    expect(entryContains(apache, '2.4.58')).toBe('out')
    expect(entryContains(apache, '3.0.0')).toBe('out')
    expect(entryContains({ ...apache, defaultStatus: 'unknown' }, '2.4.58')).toBe('unknown')
    expect(entryContains({ ranges: apache.ranges }, '2.4.58')).toBe('unknown')
  })

  it('treats a default of affected as affecting versions that are not listed', () => {
    expect(entryContains({ ...apache, defaultStatus: 'affected' }, '2.4.58')).toBe('in')
  })

  it('trusts a range the record marks unaffected', () => {
    const entry = {
      defaultStatus: 'unknown' as const,
      ranges: [
        { fixed: '2.4.58', versionType: 'semver', status: 'affected' as const },
        { introduced: '2.4.58', versionType: 'semver', status: 'unaffected' as const },
      ],
    }
    expect(entryContains(entry, '2.5.0')).toBe('out')
    expect(entryContains(entry, '2.4.0')).toBe('in')
  })

  it('does not decide when affected and unaffected ranges overlap', () => {
    const entry = {
      ranges: [
        { fixed: '3.0.0', versionType: 'semver', status: 'affected' as const },
        { introduced: '2.0.0', versionType: 'semver', status: 'unaffected' as const },
      ],
    }
    expect(entryContains(entry, '2.5.0')).toBe('unknown')
  })

  it('handles exact versions, open ranges and bounded ranges', () => {
    const exact = { defaultStatus: 'unaffected' as const, ranges: [{ introduced: '1.0.0', lastAffected: '1.0.0', versionType: 'semver', status: 'affected' as const }] }
    expect(entryContains(exact, '1.0.0')).toBe('in')
    expect(entryContains(exact, '1.0.1')).toBe('out')
    const open = { defaultStatus: 'unaffected' as const, ranges: [{ introduced: '2.0.0', versionType: 'semver', status: 'affected' as const }] }
    expect(entryContains(open, '1.9.0')).toBe('out')
    expect(entryContains(open, '99.0.0')).toBe('in')
    const all = { defaultStatus: 'unaffected' as const, ranges: [{ versionType: 'semver', status: 'affected' as const }] }
    expect(entryContains(all, '5.0.0')).toBe('in')
    const closed = { defaultStatus: 'unaffected' as const, ranges: [{ introduced: '1.0.0', lastAffected: '1.4.0', versionType: 'semver', status: 'affected' as const }] }
    expect(entryContains(closed, '1.4.0')).toBe('in')
    expect(entryContains(closed, '1.4.1')).toBe('out')
  })

  it('ignores ranges that are not semver and entries without ranges', () => {
    expect(entryContains({ defaultStatus: 'unaffected', ranges: [{ fixed: '2.4.58', versionType: 'custom', status: 'affected' }] }, '9.9.9')).toBe('unknown')
    expect(entryContains({ defaultStatus: 'unaffected', ranges: [{ fixed: '2.4.58', status: 'affected' }] }, '9.9.9')).toBe('unknown')
    expect(entryContains({ defaultStatus: 'unaffected' }, '9.9.9')).toBe('unknown')
    expect(entryContains({ defaultStatus: 'unaffected', ranges: [] }, '9.9.9')).toBe('unknown')
  })

  it('answers unknown for a version it cannot read', () => {
    expect(entryContains(apache, 'latest')).toBe('unknown')
  })

  it('answers unknown when a range the record is unsure about covers the version', () => {
    const entry = {
      defaultStatus: 'unaffected' as const,
      ranges: [
        { fixed: '2.0.0', versionType: 'semver', status: 'affected' as const },
        { introduced: '2.0.0', fixed: '2.5.0', versionType: 'semver', status: 'unknown' as const },
      ],
    }
    expect(entryContains(entry, '2.2.0')).toBe('unknown')
    expect(entryContains(entry, '3.0.0')).toBe('out')
  })
})

describe('allOut', () => {
  it('needs at least one source and every source to say out', () => {
    expect(allOut([])).toBe(false)
    expect(allOut(['out'])).toBe(true)
    expect(allOut(['out', 'out'])).toBe(true)
    expect(allOut(['out', 'unknown'])).toBe(false)
    expect(allOut(['out', 'in'])).toBe(false)
  })
})

describe('running versions that do not name one release', () => {
  // The range starts at 24.2.0. "24" parses as 24.0.0, which would be "out", but a user
  // who writes 24 may run 24.3.1, so every case here has to keep the alert.
  const cases: Array<{ ecosystem: string, range: string, partial: string[], floating: string[], exact: string }> = [
    { ecosystem: 'npm', range: '>= 24.2.0, < 24.4.0', partial: ['24', '24.1', 'v24'], floating: ['latest', 'lts', '24.x', '24.*', '*', '^24.1.0', '~24.1', '>=24'], exact: '24.1.0' },
    { ecosystem: 'go', range: '>= 1.24.2, < 1.24.4', partial: ['1', '1.24', 'v1.24'], floating: ['latest', '1.24.x'], exact: 'v1.24.1' },
    { ecosystem: 'rust', range: '>= 0.24.2, < 0.24.4', partial: ['0', '0.24'], floating: ['*', '0.24.*'], exact: '0.24.1' },
    { ecosystem: 'nuget', range: '>= 24.2.0, < 24.4.0', partial: ['24', '24.1'], floating: ['24.*', 'latest'], exact: '24.1.0' },
    { ecosystem: 'composer', range: '>= 24.2.0, < 24.4.0', partial: ['24', 'v24.1'], floating: ['24.x', 'dev-main', 'stable'], exact: '24.1.0' },
    { ecosystem: 'maven', range: '>= 24.2, < 24.4', partial: ['24'], floating: ['24.x', 'latest', 'RELEASE'], exact: '24.1' },
    { ecosystem: 'pip', range: '>= 24.2, < 24.4', partial: ['24', '1!24'], floating: ['24.*', 'latest', '24.x'], exact: '24.1' },
    { ecosystem: 'rubygems', range: '>= 24.2, < 24.4', partial: ['24'], floating: ['24.x', 'latest', '~> 24.1'], exact: '24.1' },
  ]

  for (const c of cases) {
    it(`gives no answer for a partial or floating ${c.ecosystem} version`, () => {
      for (const version of [...c.partial, ...c.floating]) {
        expect(rangeContains(c.ecosystem, c.range, version), `${c.ecosystem} ${version}`).toBe('unknown')
      }
    })

    it(`still decides for a full ${c.ecosystem} version`, () => {
      expect(rangeContains(c.ecosystem, c.range, c.exact)).toBe('out')
    })
  }

  it('does not read 24 as 24.0.0 against a CVE List range that starts at 24.2.0', () => {
    const entry = {
      defaultStatus: 'unaffected' as const,
      ranges: [{ introduced: '24.2.0', fixed: '24.4.0', versionType: 'semver', status: 'affected' as const }],
    }
    expect(entryContains(entry, '24')).toBe('unknown')
    expect(entryContains(entry, '24.2')).toBe('unknown')
    expect(entryContains(entry, '24.x')).toBe('unknown')
    expect(entryContains(entry, 'lts')).toBe('unknown')
    expect(entryContains(entry, '24.1.0')).toBe('out')
    expect(entryContains(entry, '24.3.1')).toBe('in')
  })

  it('accepts pre-release and build labels on a full version', () => {
    expect(isExactVersion('npm', '24.3.1-beta.1')).toBe(true)
    expect(isExactVersion('npm', '24.3.1+build5')).toBe(true)
    expect(isExactVersion('maven', '2.0-SNAPSHOT')).toBe(true)
    expect(isExactVersion('pip', '2.31.0.post1')).toBe(true)
    expect(isExactVersion('npm', '1.0.0-x86')).toBe(true)
  })

  it('knows a floating spelling when it sees one', () => {
    for (const text of ['latest', 'LTS', 'stable', 'main', '*', 'x', '24.x', '24.X.1', '1.*', '^1.2.3', '~1.2', '>=2', '<3', '= 2']) {
      expect(isFloatingVersion(text), text).toBe(true)
    }
    for (const text of ['24', '24.2', '4.17.20', 'v1.2.3', '1.0.0-rc.1', '1.0.0-x86', 'not a version']) {
      expect(isFloatingVersion(text), text).toBe(false)
    }
  })
})
