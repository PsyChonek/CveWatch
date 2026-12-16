export const ecosystems = ['npm', 'nuget', 'maven', 'pip', 'go', 'rubygems', 'composer', 'rust', 'actions', 'pub', 'swift', 'erlang'] as const
export type Ecosystem = typeof ecosystems[number]

export const channelTypes = ['slack', 'discord', 'teams', 'telegram', 'webhook'] as const
export type ChannelType = typeof channelTypes[number]

// A watch matches when any rule matches and no exclude term matches.
export type WatchRule
  = | { type: 'keyword', value: string }
    | { type: 'product', vendor?: string, product: string }
    | { type: 'package', ecosystem: Ecosystem, name: string }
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
}

export const defaultFilters: WatchFilters = {
  minCvss: null,
  includeUnscored: true,
  kevOnly: false,
  minEpss: null,
  exclude: [],
  notifyKev: true,
  notifyReleases: true,
}

export interface AffectedEntry {
  vendor: string
  product: string
  packageName?: string
  versions?: string[]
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
