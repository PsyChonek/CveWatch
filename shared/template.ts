// Message templates for a channel: placeholder substitution and nothing else. No loops,
// no conditions, no code, so a template can only choose which of our own facts show up
// and in what order. The template replaces the text body of an alert; the headline, the
// link and the card layout stay ours.
//
// To add a variable: put a reader in `templateVariables` and its field on `TemplateItem`.
// Names may contain dots. `verdict`, `verdict.reason` and `insight.summary` are filled only
// for watches whose relevance check is on, and read as unknown or empty before a verdict
// or an insight exists. The summary is model output about a CVE text written by third
// parties: it is capped here and escaped per channel like every other value.
//
// An unknown placeholder is refused at save time and renders as nothing, so a variable
// that is removed later never leaks `{{name}}` into a message.

export const maxTemplateLength = 1000

// What a template can read. `AlertItem` in server/utils/channels.ts satisfies it.
export interface TemplateItem {
  kind: string
  id: string
  title: string
  url: string
  summary: string
  severity: string | null
  score: number | null
  epss: number | null
  kevAddedAt: string | null
  products: string[]
  watchName: string
  matchedBy: string
  // The watch's verdict on this CVE, and the model's reading of the CVE text, when there are any.
  verdict?: { value: string, reason: string } | null
  insight?: { summary: string } | null
}

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 3).trimEnd()}...` : text
}

// Each reader returns plain text. Missing data reads as "n/a" or "unknown" so a line like
// "CVSS {{score}}" stays readable on a CVE that is not scored yet.
const verdictWords: Record<string, string> = { relevant: 'relevant', unsure: 'unsure', not_relevant: 'not relevant' }

export const templateVariables = {
  'id': item => item.id,
  'kind': item => item.kind,
  'title': item => item.title || clip(item.summary, 200),
  'description': item => clip(item.summary, 500),
  'url': item => item.url,
  'score': item => (item.score === null ? 'n/a' : item.score.toFixed(1)),
  'severity': item => item.severity?.toLowerCase() ?? 'unknown',
  'kev': item => (item.kevAddedAt ? 'yes' : 'no'),
  'epss': item => (item.epss === null ? 'n/a' : `${(item.epss * 100).toFixed(1)}%`),
  'watch': item => item.watchName,
  'matchedBy': item => item.matchedBy,
  'products': item => item.products.slice(0, 4).join(', '),
  'verdict': item => (item.verdict ? verdictWords[item.verdict.value] ?? 'unknown' : 'unknown'),
  'verdict.reason': item => (item.verdict ? clip(item.verdict.reason, 300) : ''),
  'insight.summary': item => (item.insight ? clip(item.insight.summary, 280) : ''),
} as const satisfies Record<string, (item: TemplateItem) => string>

export const templateVariableNames = Object.keys(templateVariables)

const placeholder = /\{\{\s*([A-Za-z][\w.]*)\s*\}\}/g

// Placeholder names in a template that are not in the variable list.
export function unknownPlaceholders(template: string): string[] {
  const known = new Set(templateVariableNames)
  return [...new Set([...template.matchAll(placeholder)].map(m => m[1]!))].filter(name => !known.has(name))
}

// How the text is made safe for a channel. Substituted values are untrusted (anyone can
// file a CVE), so they are always escaped. Template text is escaped too where the target
// rejects stray markup (Telegram answers 400 and the channel would be disabled).
export interface TemplateEscaping {
  value: (text: string) => string
  literal: (text: string) => string
}

export const identityEscaping: TemplateEscaping = { value: text => text, literal: text => text }

// Whole pieces only, so a cut never lands inside an escape sequence like `&amp;`.
export function renderTemplate(template: string, item: TemplateItem, escaping: TemplateEscaping = identityEscaping, maxLength = maxTemplateLength): string {
  const pieces: string[] = []
  let last = 0
  for (const match of template.matchAll(placeholder)) {
    pieces.push(escaping.literal(template.slice(last, match.index)))
    // Own keys only: `{{constructor}}` must not reach Object.prototype.
    const name = match[1]!
    pieces.push(Object.hasOwn(templateVariables, name) ? escaping.value(templateVariables[name as keyof typeof templateVariables](item)) : '')
    last = match.index + match[0].length
  }
  pieces.push(escaping.literal(template.slice(last)))

  if (pieces.join('').length <= maxLength) return pieces.join('')
  let out = ''
  for (const piece of pieces) {
    if (out.length + piece.length > maxLength - 3) break
    out += piece
  }
  return `${out.trimEnd()}...`
}

// A fixed CVE for the live preview in the editor.
export const sampleTemplateItem: TemplateItem = {
  kind: 'cve',
  id: 'CVE-2026-12345',
  title: 'Remote code execution in Example Server',
  url: 'https://cve.vazac.dev/cve/CVE-2026-12345',
  summary: 'Example Server before 2.4.1 lets an unauthenticated attacker run code through a crafted request.',
  severity: 'CRITICAL',
  score: 9.8,
  epss: 0.42,
  kevAddedAt: '2026-12-16',
  products: ['Example vendor Example Server'],
  watchName: 'Production stack',
  matchedBy: 'product example server',
  verdict: { value: 'relevant', reason: 'It is reachable over the network, your service is exposed to the internet, and the description names no condition that limits it.' },
  insight: { summary: 'A crafted request lets an unauthenticated attacker run code on the server.' },
}
