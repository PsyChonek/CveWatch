import type { AffectedEntry, AffectedRange } from './types'
import { compareVersions, isExactVersion, schemeForEcosystem } from './version-schemes'
import type { VersionScheme } from './version-schemes'

// Is a version inside what a CVE says is affected? Three answers, and only "out" can
// drop an alert: "unknown" covers missing, odd and unsupported data, and it alerts.
export type Containment = 'in' | 'out' | 'unknown'

// Several sources can describe one package (GHSA vulnerabilities, CVE List entries).
// A version is excluded only when every one of them says "out".
export function allOut(results: Containment[]): boolean {
  return results.length > 0 && results.every(r => r === 'out')
}

type Operator = '<' | '<=' | '>' | '>=' | '='
interface Clause { op: Operator, version: string }

// GitHub advisories write a range as comma separated clauses that all must hold:
// ">= 1.0.0, < 1.2.3", "< 4.17.21", "= 2.0".
export function parseVulnerableRange(range: string): Clause[] | null {
  const clauses: Clause[] = []
  for (const part of range.split(',')) {
    const m = part.trim().match(/^(<=|>=|<|>|=)\s*(\S+)$/)
    if (!m) return null
    clauses.push({ op: m[1] as Operator, version: m[2]! })
  }
  return clauses.length ? clauses : null
}

function holds(op: Operator, order: number): boolean {
  switch (op) {
    case '<': return order < 0
    case '<=': return order <= 0
    case '>': return order > 0
    case '>=': return order >= 0
    case '=': return order === 0
  }
}

// `version` is the one the user runs. A partial or floating one cannot be placed
// against a range, whatever the range says.
function allClauses(scheme: VersionScheme, clauses: Clause[], version: string): Containment {
  if (!isExactVersion(scheme, version)) return 'unknown'
  let inside = true
  for (const clause of clauses) {
    const order = compareVersions(scheme, version, clause.version)
    if (order === null) return 'unknown'
    if (!holds(clause.op, order)) inside = false
  }
  return inside ? 'in' : 'out'
}

// A GHSA `vulnerableRange` of a package in the given ecosystem.
export function rangeContains(ecosystem: string, range: string | undefined, version: string): Containment {
  const scheme = schemeForEcosystem(ecosystem)
  const clauses = range ? parseVulnerableRange(range) : null
  return scheme && clauses ? allClauses(scheme, clauses, version) : 'unknown'
}

// CVE List ranges are compared only when the record says its versions are semver;
// "custom", "git", "rpm" and the like have no order we can trust.
function structuredRangeContains(range: AffectedRange, version: string): Containment {
  if (range.versionType?.toLowerCase() !== 'semver') return 'unknown'
  const clauses: Clause[] = []
  if (range.introduced) clauses.push({ op: '>=', version: range.introduced })
  if (range.fixed) clauses.push({ op: '<', version: range.fixed })
  if (range.lastAffected) clauses.push({ op: '<=', version: range.lastAffected })
  return allClauses('semver', clauses, version)
}

// One `affected` entry of a CVE record. "Out" needs an explicit statement: the version
// lies in a range the CNA marks unaffected, or outside every affected range of a
// record whose default status is "unaffected". A default of "unknown" (or none) says
// nothing about versions that are not listed, so those stay "unknown".
export function entryContains(entry: Pick<AffectedEntry, 'ranges' | 'defaultStatus'>, version: string): Containment {
  if (!entry.ranges?.length) return 'unknown'
  const by = (status: AffectedRange['status']) =>
    entry.ranges!.filter(r => r.status === status).map(r => structuredRangeContains(r, version))
  const affected = by('affected')
  const unaffected = by('unaffected')
  if (by('unknown').some(r => r !== 'out')) return 'unknown'
  if (affected.includes('in')) return unaffected.includes('in') ? 'unknown' : 'in'
  if (affected.includes('unknown')) return 'unknown'
  if (unaffected.includes('in')) return 'out'
  if (entry.defaultStatus === 'unaffected' && affected.length) return 'out'
  return entry.defaultStatus === 'affected' ? 'in' : 'unknown'
}
