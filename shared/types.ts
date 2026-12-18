import { conditionMatches, storedConditionTree, watchConditionLimits } from './conditions'
import type { ConditionMatch, ConditionNode } from './conditions'
import type { CvssColumns } from './cvss'

export const ecosystems = ['npm', 'nuget', 'maven', 'pip', 'go', 'rubygems', 'composer', 'rust', 'actions', 'pub', 'swift', 'erlang'] as const
export type Ecosystem = typeof ecosystems[number]

export const channelTypes = ['slack', 'discord', 'teams', 'telegram', 'webhook'] as const
export type ChannelType = typeof channelTypes[number]

// A watch matches when any rule matches and no exclude term matches. `versions` are the
// versions the user runs: a CVE is skipped only when its version data clearly rules
// out every one of them, and an alert goes out whenever that data is missing or odd.
// A product rule's `exclude` lists terms that take a product name out of the rule
// (".net" without "framework"): such an affected entry or CPE does not count for it, while
// the CVE still matches through any other entry the rule names.
export type WatchRule
  = | { type: 'keyword', value: string }
    | { type: 'product', vendor?: string, product: string, versions?: string[], exclude?: string[] }
    | { type: 'package', ecosystem: Ecosystem, name: string, versions?: string[] }
    | { type: 'repo', value: string }

export interface WatchFilters {
  // Null means any score.
  minCvss: number | null
  // New CVEs often arrive before anyone scores them. Default true so a fresh
  // critical bug is not dropped just because the score is still missing.
  includeUnscored: boolean
  kevOnly: boolean
  minEpss: number | null
  exclude: string[]
  notifyKev: boolean
  notifyReleases: boolean
  // CVSS vector filters. A CVE without a vector passes all three.
  networkOnly: boolean
  noPrivileges: boolean
  noUserInteraction: boolean
  // A CVE on the CISA KEV list skips minCvss, includeUnscored and minEpss: "exploited in
  // the wild" outranks any score, and EPSS often lags behind a KEV listing. Default true.
  kevBypass: boolean
  // With minEpss: whether a CVE that has no EPSS score yet passes. EPSS scores a new CVE
  // about a day after it is published, so true (the default) lets fresh CVEs through
  // unscored. False holds them back; the daily EPSS run then alerts the ones whose first
  // score reaches minEpss (createEpssAlerts).
  includeUnscoredEpss: boolean
  // The watch's own conditions (shared/conditions.ts), with groups for "and", "or" and
  // "not", on top of the fixed filters above. `match` says how the top list combines.
  // They never apply to release alerts, which have no CVE record.
  conditions: ConditionNode[]
  match: ConditionMatch
}

export const defaultFilters: WatchFilters = {
  minCvss: null,
  includeUnscored: true,
  kevOnly: false,
  minEpss: null,
  exclude: [],
  notifyKev: true,
  notifyReleases: true,
  networkOnly: false,
  noPrivileges: false,
  noUserInteraction: false,
  kevBypass: true,
  includeUnscoredEpss: true,
  conditions: [],
  match: 'all',
}

// Watches saved before a filter existed lack its key in the stored JSON. Stored conditions
// that no longer have a valid shape are dropped, which lets everything through: a broken
// condition must never be the reason a security alert disappears.
export function normalizeFilters(filters: Partial<WatchFilters> | null | undefined): WatchFilters {
  const merged = { ...defaultFilters, ...filters }
  const conditions = storedConditionTree(merged.conditions, watchConditionLimits) ?? []
  const match = conditions.length ? (conditionMatches.find(m => m === merged.match) ?? 'all') : 'all'
  return { ...merged, conditions, match }
}

// What happens to an alert the verdict (shared/verdict.ts) calls not relevant:
// off      no check at all
// label    delivered at once, the verdict is attached for history and webhooks
// downgrade held and sent in the daily digest with the reason
// suppress not delivered, still recorded in the watch history
export const aiTriageModes = ['off', 'label', 'downgrade', 'suppress'] as const
export type AiTriage = typeof aiTriageModes[number]
export const defaultAiTriage: AiTriage = 'label'

export type VersionStatus = 'affected' | 'unaffected' | 'unknown'

// One entry of a CVE record's `versions`, kept structured so it can be compared.
// The bounds are plain version strings in the scheme named by `versionType`:
//   introduced    first affected version, inclusive; absent means from the start
//   fixed         first fixed version, exclusive ("lessThan")
//   lastAffected  last affected version, inclusive ("lessThanOrEqual")
// Neither upper bound means open ended; both equal to `introduced` means one exact version.
export interface AffectedRange {
  introduced?: string
  fixed?: string
  lastAffected?: string
  versionType?: string
  status: VersionStatus
}

export interface AffectedEntry {
  vendor: string
  product: string
  packageName?: string
  // Display strings, capped at 10 entries. Never compared; see `ranges`.
  versions?: string[]
  // Absent when the record gave no versions or any of them could not be represented:
  // a CVE with unknown versions always alerts.
  ranges?: AffectedRange[]
  defaultStatus?: VersionStatus
}

export interface PackageRef {
  ecosystem: string
  name: string
  vulnerableRange?: string
  patched?: string
}

// Roles from the CVE JSON 5 schema; anything else is stored as "other".
export const creditTypes = ['finder', 'reporter', 'analyst', 'coordinator', 'remediation developer', 'remediation reviewer', 'remediation verifier', 'tool', 'sponsor', 'other'] as const
export type CreditType = typeof creditTypes[number]

export interface CveCredit {
  name: string
  type: CreditType
}

export interface CveReference {
  url: string
  tags?: string[]
}

// The subset of a stored CVE the matcher needs.
export interface MatchableCve {
  id: string
  title: string | null
  description: string
  haystack: string
  affected: AffectedEntry[]
  cpes: string[]
  packages: PackageRef[]
  references: CveReference[]
  cvssScore: number | null
  // Upper case band as stored: CRITICAL, HIGH, MEDIUM, LOW or NONE.
  severity: string | null
  vector: CvssColumns
  epss: number | null
  kevAddedAt: string | null
}

export interface MatchableRelease {
  repo: string
  tag: string
  title: string
  summary: string
  cveIds: string[]
}
