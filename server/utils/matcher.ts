import { cveFacts, evaluateConditions, filtersToConditions } from '../../shared/conditions'
import { containsTerm, normalizeText, parseCpe } from '../../shared/text'
import type { AffectedEntry, MatchableCve, MatchableRelease, WatchFilters, WatchRule } from '../../shared/types'
import { normalizeFilters } from '../../shared/types'
import { allOut, entryContains, rangeContains } from '../../shared/versions'
import type { Containment } from '../../shared/versions'

export { containsTerm, normalizeText, parseCpe }

export interface MatchResult {
  matched: boolean
  by: string
}

const noMatch: MatchResult = { matched: false, by: '' }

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

type ProductRule = Extract<WatchRule, { type: 'product' }>

// The rule's product and vendor as whole terms, and none of its exclude terms in the
// product name, so ".net" without "framework" leaves "Microsoft .NET Framework 4.8" out.
function nameMatches(c: { vendor: string, product: string }, rule: ProductRule): boolean {
  return containsTerm(c.product, rule.product)
    && (!rule.vendor || containsTerm(c.vendor, rule.vendor))
    && !(rule.exclude ?? []).some(term => containsTerm(c.product, term))
}

function affectedEntriesFor(cve: MatchableCve, rule: ProductRule): AffectedEntry[] {
  return cve.affected.filter(a => nameMatches({ vendor: normalizeText(a.vendor), product: normalizeText(a.product) }, rule))
}

function matchProduct(cve: MatchableCve, rule: ProductRule): boolean {
  if (affectedEntriesFor(cve, rule).length) return true
  return cve.cpes.some((cpe) => {
    const parsed = parseCpe(cpe)
    return parsed !== null && nameMatches(parsed, rule)
  })
}

function matchPackage(cve: MatchableCve, ecosystem: string, name: string): boolean {
  const wanted = name.toLowerCase()
  if (cve.packages.some(p => p.ecosystem.toLowerCase() === ecosystem && p.name.toLowerCase() === wanted)) return true
  return cve.affected.some(a => a.packageName?.toLowerCase() === wanted)
}

// A rule's versions drop the CVE only when the record's version data clearly rules out
// every one of them. `sourcesFor` lists what each source of version data says about
// one version; no source, or any source that is unsure, keeps the alert.
function versionsRuledOut(versions: string[] | undefined, sourcesFor: (version: string) => Containment[]): boolean {
  const listed = (versions ?? []).map(v => v.trim()).filter(Boolean)
  return listed.length > 0 && listed.every(v => allOut(sourcesFor(v)))
}

// Only entries that match the rule by name count. A product that matched through a CPE
// alone has no version data we can read, so it stays "unknown" and alerts.
function productRuledOut(cve: MatchableCve, rule: ProductRule): boolean {
  const entries = affectedEntriesFor(cve, rule)
  return versionsRuledOut(rule.versions, version => entries.map(e => entryContains(e, version)))
}

// Two kinds of source: GitHub advisory ranges on the package refs, and CVE List ranges
// on the affected entries that name the package.
function packageRuledOut(cve: MatchableCve, rule: Extract<WatchRule, { type: 'package' }>): boolean {
  const wanted = rule.name.toLowerCase()
  const refs = cve.packages.filter(p => p.ecosystem.toLowerCase() === rule.ecosystem && p.name.toLowerCase() === wanted)
  const entries = cve.affected.filter(a => a.packageName?.toLowerCase() === wanted)
  return versionsRuledOut(rule.versions, (version) => {
    const results = entries.map(e => entryContains(e, version))
    for (const ref of refs) {
      // A ref without a range is the CVE List's own package list; its entry answers for it.
      if (ref.vulnerableRange) results.push(rangeContains(rule.ecosystem, ref.vulnerableRange, version))
      else if (!entries.length) results.push('unknown')
    }
    return results
  })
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
    case 'product': {
      const name = rule.vendor ? `product ${rule.vendor} / ${rule.product}` : `product ${rule.product}`
      return rule.exclude?.length ? `${name} (not ${rule.exclude.join(', ')})` : name
    }
    case 'package': return `package ${rule.ecosystem}:${rule.name}`
    case 'repo': return `repo ${rule.value}`
  }
}

export function ruleMatchesCve(rule: WatchRule, cve: MatchableCve): boolean {
  switch (rule.type) {
    case 'keyword': return containsTerm(cve.haystack, rule.value)
    case 'product': return matchProduct(cve, rule) && !productRuledOut(cve, rule)
    case 'package': return matchPackage(cve, rule.ecosystem, rule.name) && !packageRuledOut(cve, rule)
    case 'repo': return matchRepo(cve, rule.value)
  }
}

// The score, EPSS and vector filters run through the condition engine, where missing
// data passes: EPSS arrives a day after the CVE, and many CVEs have no vector yet.
// A KEV listing skips the score thresholds unless the watch turned `kevBypass` off.
export function passesFilters(cve: MatchableCve, rawFilters: WatchFilters): boolean {
  const filters = normalizeFilters(rawFilters)
  const conditions = filtersToConditions(filters, { kev: Boolean(cve.kevAddedAt) })
  if (conditions.length && !evaluateConditions(conditions, cveFacts(cve))) return false
  return !filters.exclude.some(term => containsTerm(cve.haystack, term))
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
