// Text helpers shared by the matcher and the condition engine.
export function normalizeText(value: string): string {
  return value.toLowerCase().replace(/_/g, ' ').replace(/\s+/g, ' ').trim()
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

const regexCache = new Map<string, RegExp>()

// Whole-term match: "iis" matches "microsoft iis 10" but not "iiss" or "kiis".
// `haystack` must already be normalized.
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
