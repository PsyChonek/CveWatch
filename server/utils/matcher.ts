import type { AffectedEntry, MatchableCve, MatchableRelease, WatchFilters, WatchRule } from '../../shared/types'

export interface MatchResult {
  matched: boolean
  by: string
}

const noMatch: MatchResult = { matched: false, by: '' }

export function normalizeText(value: string): string {
  return value.toLowerCase().replace(/_/g, ' ').replace(/\s+/g, ' ').trim()
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

const regexCache = new Map<string, RegExp>()

// Whole-term match: "iis" matches "microsoft iis 10" but not "iiss" or "kiis".
export function containsTerm(haystack: string, term: string): boolean {
  const needle = normalizeText(term)
  if (!needle) return false
  let re = regexCache.get(needle)
  if (!re) {
    re = new RegExp(`(^|[^a-z0-9])${escapeRegex(needle)}($|[^a-z0-9])`)
    if (regexCache.size > 5000) regexCache.clear()
    regexCache.set(needle, re)
  }
  return re.test(haystack)
}

// cpe:2.3:a:vendor:product:... and cpe:/a:vendor:product:...
export function parseCpe(cpe: string): { vendor: string, product: string } | null {
  const parts = cpe.startsWith('cpe:2.3:') ? cpe.slice(8).split(':') : cpe.startsWith('cpe:/') ? cpe.slice(5).split(':') : null
  if (!parts || parts.length < 3) return null
  return { vendor: normalizeText(parts[1] ?? ''), product: normalizeText(parts[2] ?? '') }
}

export function buildHaystack(input: {
  title?: string | null
  description: string
  affected: AffectedEntry[]
  cpes: string[]
  packages: { ecosystem: string, name: string }[]
  ghsaIds?: string[]
}): string {
  const parts = [input.title ?? '', input.description]
  for (const a of input.affected) parts.push(a.vendor, a.product, a.packageName ?? '')
  for (const cpe of input.cpes) {
    const parsed = parseCpe(cpe)
    if (parsed) parts.push(parsed.vendor, parsed.product)
  }
  for (const p of input.packages) parts.push(p.name)
  parts.push(...(input.ghsaIds ?? []))
  return normalizeText(parts.filter(Boolean).join(' \n '))
}

function matchProduct(cve: MatchableCve, vendor: string | undefined, product: string): boolean {
  const candidates: { vendor: string, product: string }[] = cve.affected.map(a => ({
    vendor: normalizeText(a.vendor),
    product: normalizeText(a.product),
  }))
  for (const cpe of cve.cpes) {
    const parsed = parseCpe(cpe)
    if (parsed) candidates.push(parsed)
  }
  return candidates.some(c =>
    containsTerm(c.product, product) && (!vendor || containsTerm(c.vendor, vendor)),
  )
}

function matchPackage(cve: MatchableCve, ecosystem: string, name: string): boolean {
  const wanted = name.toLowerCase()
  if (cve.packages.some(p => p.ecosystem.toLowerCase() === ecosystem && p.name.toLowerCase() === wanted)) return true
  return cve.affected.some(a => a.packageName?.toLowerCase() === wanted)
}

function matchRepo(cve: MatchableCve, repo: string): boolean {
  const needle = `github.com/${repo.toLowerCase()}`
  return cve.references.some((r) => {
    const url = r.url.toLowerCase()
    return url.includes(`${needle}/`) || url.endsWith(needle)
  })
}

export function describeRule(rule: WatchRule): string {
  switch (rule.type) {
    case 'keyword': return `keyword "${rule.value}"`
    case 'product': return rule.vendor ? `product ${rule.vendor} / ${rule.product}` : `product ${rule.product}`
    case 'package': return `package ${rule.ecosystem}:${rule.name}`
    case 'repo': return `repo ${rule.value}`
  }
}

export function ruleMatchesCve(rule: WatchRule, cve: MatchableCve): boolean {
  switch (rule.type) {
    case 'keyword': return containsTerm(cve.haystack, rule.value)
    case 'product': return matchProduct(cve, rule.vendor, rule.product)
    case 'package': return matchPackage(cve, rule.ecosystem, rule.name)
    case 'repo': return matchRepo(cve, rule.value)
  }
}

export function passesFilters(cve: MatchableCve, filters: WatchFilters): boolean {
  if (filters.kevOnly && !cve.kevAddedAt) return false
  if (filters.minCvss !== null) {
    if (cve.cvssScore === null) {
      if (!filters.includeUnscored) return false
    }
    else if (cve.cvssScore < filters.minCvss) {
      return false
    }
  }
  // EPSS is published a day after the CVE, so a missing score passes.
  if (filters.minEpss !== null && cve.epss !== null && cve.epss < filters.minEpss) return false
  if (filters.exclude.some(term => containsTerm(cve.haystack, term))) return false
  return true
}

export function matchCve(rules: WatchRule[], filters: WatchFilters, cve: MatchableCve): MatchResult {
  const rule = rules.find(r => ruleMatchesCve(r, cve))
  if (!rule) return noMatch
  if (!passesFilters(cve, filters)) return noMatch
  return { matched: true, by: describeRule(rule) }
}

export function matchRelease(rules: WatchRule[], filters: WatchFilters, release: MatchableRelease): MatchResult {
  if (!filters.notifyReleases) return noMatch
  const repo = release.repo.toLowerCase()
  const rule = rules.find(r => r.type === 'repo' && r.value.toLowerCase() === repo)
  return rule ? { matched: true, by: describeRule(rule) } : noMatch
}

// Terms used to prefilter stored CVEs in SQL before the exact matcher runs.
export function prefilterTerms(rules: WatchRule[]): string[] {
  const terms = new Set<string>()
  for (const rule of rules) {
    if (rule.type === 'keyword') terms.add(normalizeText(rule.value))
    else if (rule.type === 'product') terms.add(normalizeText(rule.product))
    else if (rule.type === 'package') terms.add(rule.name.toLowerCase())
  }
  return [...terms].filter(Boolean)
}
