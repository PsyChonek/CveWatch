import type { InventoryItem } from '../../shared/catalog'
import type { MatchableCve, WatchRule } from '../../shared/types'
import { normalizeText, ruleMatchesCve } from './matcher'

// What a CVE naming only this item would look like to the matcher, so "is it watched"
// asks the same code that decides real alerts. No version data, so version lists on the
// rules never rule it out: a rule for the product counts, whatever versions it lists.
function itemAsCve(item: InventoryItem): MatchableCve {
  // A package is named only through `packages`, with its ecosystem: the matcher also
  // accepts a bare affected packageName from any ecosystem, which would let a pip rule
  // count for an npm package.
  const affected = item.kind === 'product' ? [{ vendor: item.vendor, product: item.product }] : []
  return {
    id: item.id,
    title: null,
    description: '',
    haystack: normalizeText([item.vendor, item.product].filter(Boolean).join(' ')),
    affected,
    cpes: [],
    packages: item.kind === 'package' && item.ecosystem ? [{ ecosystem: item.ecosystem, name: item.product }] : [],
    references: [],
    cvssScore: null,
    severity: null,
    vector: { av: null, ac: null, at: null, pr: null, ui: null, scope: null },
    epss: null,
    kevAddedAt: null,
  }
}

// The watches whose rules would alert on a CVE about this item.
export function watchesCovering(item: InventoryItem, watches: { id: string, name: string, enabled: boolean, rules: WatchRule[] }[]) {
  const cve = itemAsCve(item)
  return watches.filter(w => w.rules.some(rule => ruleMatchesCve(rule, cve))).map(w => ({ id: w.id, name: w.name, enabled: w.enabled }))
}
