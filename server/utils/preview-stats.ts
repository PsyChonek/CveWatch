import { containsTerm, normalizeText, parseCpe } from '../../shared/text'
import type { MatchableCve, WatchRule } from '../../shared/types'
import { ruleMatchesCve } from './matcher'

// Why a keyword rule is noisy: a whole-word keyword such as "keycloak" also hits CVEs of
// other vendors that only mention the name (Quarkus, WildFly, Netty). For each keyword
// rule of a preview this counts its matches per vendor and, when one vendor ships a
// product named like the keyword, proposes the product rule and how many of the matches
// it would keep.

const notAVendor = new Set(['', 'n/a', 'na', 'unknown', '*', '-'])
const topVendors = 5

function vendorsOf(cve: MatchableCve): Set<string> {
  const out = new Set<string>()
  for (const a of cve.affected) out.add(normalizeText(a.vendor))
  for (const cpe of cve.cpes) {
    const parsed = parseCpe(cpe)
    if (parsed) out.add(parsed.vendor)
  }
  for (const name of out) if (notAVendor.has(name)) out.delete(name)
  return out
}

// Vendors whose own product carries the keyword in its name, per CVE.
function productVendorsOf(cve: MatchableCve, keyword: string): Set<string> {
  const out = new Set<string>()
  for (const a of cve.affected) {
    if (containsTerm(normalizeText(a.product), keyword)) out.add(normalizeText(a.vendor))
  }
  for (const cpe of cve.cpes) {
    const parsed = parseCpe(cpe)
    if (parsed && containsTerm(parsed.product, keyword)) out.add(parsed.vendor)
  }
  for (const name of out) if (notAVendor.has(name)) out.delete(name)
  return out
}

function count(map: Map<string, number>, key: string) {
  map.set(key, (map.get(key) ?? 0) + 1)
}

function ranked(map: Map<string, number>, limit: number) {
  return [...map.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit).map(([vendor, matches]) => ({ vendor, matches }))
}

export interface KeywordStats {
  keyword: string
  matches: number
  // How many different vendors the matches name, and the largest ones.
  vendorCount: number
  vendors: { vendor: string, matches: number }[]
  // A product rule for the vendor that ships a product of that name, when it would drop
  // matches; `matches` is how many of this keyword's matches it keeps.
  suggestion?: { rule: Extract<WatchRule, { type: 'product' }>, matches: number }
}

// `matched` are the CVEs the whole watch matched (its filters already applied).
export function keywordStats(rules: WatchRule[], matched: MatchableCve[]): KeywordStats[] {
  const out: KeywordStats[] = []
  for (const rule of rules) {
    if (rule.type !== 'keyword') continue
    const keyword = normalizeText(rule.value)
    const hits = matched.filter(cve => ruleMatchesCve(rule, cve))
    if (!hits.length) continue
    const vendors = new Map<string, number>()
    const owners = new Map<string, number>()
    for (const cve of hits) {
      for (const vendor of vendorsOf(cve)) count(vendors, vendor)
      for (const vendor of productVendorsOf(cve, keyword)) count(owners, vendor)
    }
    const [owner] = ranked(owners, 1)
    const stats: KeywordStats = { keyword: rule.value, matches: hits.length, vendorCount: vendors.size, vendors: ranked(vendors, topVendors) }
    if (owner && owner.matches < hits.length) {
      stats.suggestion = { rule: { type: 'product', vendor: owner.vendor, product: keyword }, matches: owner.matches }
    }
    out.push(stats)
  }
  return out
}
