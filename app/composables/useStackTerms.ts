import { suggestionsFor } from '~~/shared/aliases'
import type { WatchRule } from '~~/shared/types'

// Turns "Keycloak, IIS" into keyword rules plus the known aliases for each.
export function stackToRules(input: string): WatchRule[] {
  const rules: WatchRule[] = []
  const seen = new Set<string>()
  const add = (rule: WatchRule) => {
    const key = JSON.stringify(rule)
    if (!seen.has(key)) {
      seen.add(key)
      rules.push(rule)
    }
  }
  for (const raw of input.split(',')) {
    const term = raw.trim()
    if (term.length < 2) continue
    const aliases = suggestionsFor(term)
    if (aliases.length) aliases.forEach(add)
    else add({ type: 'keyword', value: term.slice(0, 100) })
  }
  return rules.slice(0, 100)
}
