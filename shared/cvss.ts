// Splits a CVSS vector into its base metrics for the CVE detail page. Values are
// listed from least to most risky, so a value's rank says how bad it is on that
// metric alone. Temporal, threat and environmental metrics are left out.
const impact = ['N', 'L', 'H']

const base: Record<string, Record<string, string[]>> = {
  3: {
    AV: ['P', 'L', 'A', 'N'],
    AC: ['H', 'L'],
    PR: ['H', 'L', 'N'],
    UI: ['R', 'N'],
    S: ['U', 'C'],
    C: impact,
    I: impact,
    A: impact,
  },
  4: {
    AV: ['P', 'L', 'A', 'N'],
    AC: ['H', 'L'],
    AT: ['P', 'N'],
    PR: ['H', 'L', 'N'],
    UI: ['A', 'P', 'N'],
    VC: impact,
    VI: impact,
    VA: impact,
    SC: impact,
    SI: impact,
    SA: impact,
  },
}

export interface CvssMetric {
  key: string
  value: string
  rank: number // 0 = least risky value of this metric
  levels: number // how many values the metric has
}

export interface CvssVector {
  version: '3.0' | '3.1' | '4.0'
  metrics: CvssMetric[]
}

// The base metrics that watch filters and routes read, one letter each, as stored in
// the `cvss_*` columns of `cves`. `at` exists in v4 only and `scope` in v3 only.
export interface CvssColumns {
  av: string | null
  ac: string | null
  at: string | null
  pr: string | null
  ui: string | null
  scope: string | null
}

export const emptyCvssColumns: CvssColumns = { av: null, ac: null, at: null, pr: null, ui: null, scope: null }

const columnSpec: Record<'3' | '4', [keyof CvssColumns, string, string][]> = {
  3: [['av', 'AV', 'NALP'], ['ac', 'AC', 'LH'], ['pr', 'PR', 'NLH'], ['ui', 'UI', 'NR'], ['scope', 'S', 'UC']],
  4: [['av', 'AV', 'NALP'], ['ac', 'AC', 'LH'], ['at', 'AT', 'NP'], ['pr', 'PR', 'NLH'], ['ui', 'UI', 'NPA']],
}

// Reads each metric on its own, unlike parseCvssVector which is all or nothing: a
// vector with one bad value still tells us the attack vector, and anything unknown
// stays null so every filter lets it through. The SQL backfill in migration 0006
// follows the same rules; keep the two in step.
export function cvssColumns(vector: string | null | undefined): CvssColumns {
  const match = vector?.trim().match(/^CVSS:(?:(3)\.[01]|(4)\.0)\/(.+)$/)
  if (!match) return { ...emptyCvssColumns }
  const given = new Map(match[3]!.split('/').map((part) => {
    const [k, v] = part.split(':')
    return [k ?? '', v ?? ''] as const
  }))
  const out = { ...emptyCvssColumns }
  for (const [column, key, allowed] of columnSpec[match[1] ? '3' : '4']) {
    const value = given.get(key)
    if (value && value.length === 1 && allowed.includes(value)) out[column] = value
  }
  return out
}

export function parseCvssVector(vector: string | null | undefined): CvssVector | null {
  const match = vector?.trim().match(/^CVSS:(3\.0|3\.1|4\.0)\/(.+)$/)
  if (!match) return null
  const version = match[1] as CvssVector['version']
  const spec = base[version[0]!]!
  const given = new Map(match[2]!.split('/').map((part) => {
    const [k, v] = part.split(':')
    return [k ?? '', v ?? ''] as const
  }))
  const metrics: CvssMetric[] = []
  for (const [key, values] of Object.entries(spec)) {
    const value = given.get(key)
    const rank = value ? values.indexOf(value) : -1
    if (rank < 0) return null
    metrics.push({ key, value: value!, rank, levels: values.length })
  }
  return { version, metrics }
}
