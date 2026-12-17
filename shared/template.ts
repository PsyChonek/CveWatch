// Message templates for a channel: placeholder substitution plus on/off sections. No
// loops, no expressions, no code, so a template can only choose which of our own facts
// show up, in what order, and which lines apply to which alerts. The template replaces the
// text body of an alert; the headline, the link and the card layout stay ours.
//
// To add a variable: put a reader in `templateVariables` and its field on `TemplateItem`.
// Names may contain dots. `verdict`, `verdict.reason` and `insight.summary` are filled only
// for watches whose relevance check is on, and read as unknown or empty before a verdict
// or an insight exists. The summary is model output about a CVE text written by third
// parties: it is capped here and escaped per channel like every other value.
//
// `{{link}}` is the one placeholder a channel renders itself: a link to the CVE page in the
// channel's own syntax (TemplateEscaping.link), so a template never writes link markup.
//
// Sections: `{{#kev}}...{{/kev}}` keeps its text only when the flag holds, `{{^kev}}...{{/kev}}`
// only when it does not. Flags are the fixed list in `templateSections`. Sections are
// expanded on the template text before any value is substituted, so a CVE title that
// contains `{{#kev}}` stays plain text.
//
// An unknown placeholder or section, or an unclosed section, is refused at save time
// (templateProblems). A placeholder removed later renders as nothing, so a stale template
// never leaks `{{name}}` into a message.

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
  // Plain text where the channel has no link syntax (webhook `text`); see TemplateEscaping.link.
  'link': item => `${item.id} (${item.url})`,
} as const satisfies Record<string, (item: TemplateItem) => string>

export const templateVariableNames = Object.keys(templateVariables)

// The flags a section can test.
export const templateSections = {
  kev: item => Boolean(item.kevAddedAt),
  critical: item => item.severity?.toLowerCase() === 'critical',
  high: item => item.severity?.toLowerCase() === 'high',
  medium: item => item.severity?.toLowerCase() === 'medium',
  low: item => item.severity?.toLowerCase() === 'low',
  scored: item => item.score !== null,
  release: item => item.kind === 'release',
  relevant: item => item.verdict?.value === 'relevant',
} as const satisfies Record<string, (item: TemplateItem) => boolean>

export const templateSectionNames = Object.keys(templateSections)

const placeholder = /\{\{\s*([A-Za-z][\w.]*)\s*\}\}/g
const sectionTag = /\{\{\s*([#^/])\s*([A-Za-z][\w.]*)\s*\}\}/g
// One innermost-first pass: an opening tag, the text up to its own closing tag.
const sectionBlock = /\{\{\s*([#^])\s*([A-Za-z][\w.]*)\s*\}\}([\s\S]*?)\{\{\s*\/\s*\2\s*\}\}/g

// Placeholder names in a template that are not in the variable list.
export function unknownPlaceholders(template: string): string[] {
  const known = new Set(templateVariableNames)
  return [...new Set([...template.matchAll(placeholder)].map(m => m[1]!))].filter(name => !known.has(name))
}

// What keeps a template from being saved. `names` are placeholder or section names.
export type TemplateProblem
  = | { code: 'unknownPlaceholder', names: string[] }
    | { code: 'unknownSection', names: string[] }
    | { code: 'unclosedSection', names: [string] }
    | { code: 'strayClose', names: [string] }

export function templateProblems(template: string): TemplateProblem[] {
  const problems: TemplateProblem[] = []
  const unknown = unknownPlaceholders(template)
  if (unknown.length) problems.push({ code: 'unknownPlaceholder', names: unknown })
  const sections = new Set(templateSectionNames)
  const badSections = new Set<string>()
  const open: string[] = []
  for (const [, sign, name] of template.matchAll(sectionTag)) {
    if (!sections.has(name!)) badSections.add(name!)
    if (sign !== '/') open.push(name!)
    else if (open.at(-1) === name) open.pop()
    else return [...problems, { code: 'strayClose', names: [name!] }]
  }
  if (badSections.size) problems.push({ code: 'unknownSection', names: [...badSections] })
  if (open.length) problems.push({ code: 'unclosedSection', names: [open.at(-1)!] })
  return problems
}

// The English sentence for a problem, for API and MCP errors.
export function templateProblemText(problem: TemplateProblem): string {
  const [first] = problem.names
  switch (problem.code) {
    case 'unknownPlaceholder': return `Unknown placeholder: ${problem.names.map(n => `{{${n}}}`).join(', ')}. Use one of ${templateVariableNames.map(n => `{{${n}}}`).join(', ')}`
    case 'unknownSection': return `Unknown section: ${problem.names.join(', ')}. Use one of ${templateSectionNames.join(', ')}, as {{#kev}}...{{/kev}} or {{^kev}}...{{/kev}}`
    case 'unclosedSection': return `Section {{#${first}}} is not closed with {{/${first}}}`
    case 'strayClose': return `{{/${first}}} closes a section that is not open`
  }
}

// Keeps or drops each section's text by its flag. Innermost sections go first, so nested
// sections of different flags work; an unknown flag counts as off.
function expandSections(template: string, item: TemplateItem): string {
  let text = template
  for (let pass = 0; pass < 50; pass++) {
    const next = text.replace(sectionBlock, (_all, sign: string, name: string, body: string) => {
      const on = Object.hasOwn(templateSections, name) && templateSections[name as keyof typeof templateSections](item)
      return (sign === '#') === on ? body : ''
    })
    if (next === text) break
    text = next
  }
  // Stray tags of a template saved before it was checked are dropped, not shown.
  return text.replace(sectionTag, '')
}

// How the text is made safe for a channel. Substituted values are untrusted (anyone can
// file a CVE), so they are always escaped. Template text is escaped too where the target
// rejects stray markup (Telegram answers 400 and the channel would be disabled).
export interface TemplateEscaping {
  value: (text: string) => string
  literal: (text: string) => string
  // `{{link}}` in the channel's link syntax, already safe to insert. Without it the
  // placeholder reads as plain text through `value`.
  link?: (url: string, text: string) => string
}

export const identityEscaping: TemplateEscaping = { value: text => text, literal: text => text }

// Whole pieces only, so a cut never lands inside an escape sequence like `&amp;`.
export function renderTemplate(template: string, item: TemplateItem, escaping: TemplateEscaping = identityEscaping, maxLength = maxTemplateLength): string {
  const text = expandSections(template, item)
  const pieces: string[] = []
  let last = 0
  for (const match of text.matchAll(placeholder)) {
    pieces.push(escaping.literal(text.slice(last, match.index)))
    // Own keys only: `{{constructor}}` must not reach Object.prototype.
    const name = match[1]!
    if (name === 'link' && escaping.link) pieces.push(escaping.link(item.url, item.id))
    else pieces.push(Object.hasOwn(templateVariables, name) ? escaping.value(templateVariables[name as keyof typeof templateVariables](item)) : '')
    last = match.index + match[0].length
  }
  pieces.push(escaping.literal(text.slice(last)))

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
