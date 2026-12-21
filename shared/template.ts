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

import { eventWords } from './alert-event'
import type { AlertEvent } from './alert-event'

export const maxTemplateLength = 1000

// What a template can read. `AlertItem` in server/utils/channels.ts satisfies it.
export interface TemplateItem {
  kind: string
  // Why the alert arrives now (shared/alert-event.ts).
  event: AlertEvent
  id: string
  title: string
  url: string
  summary: string
  severity: string | null
  score: number | null
  epss: number | null
  kevAddedAt: string | null
  publishedAt: string | null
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
  'event': item => eventWords[item.event],
  'title': item => item.title || clip(item.summary, 200),
  'description': item => clip(item.summary, 500),
  'url': item => item.url,
  'score': item => (item.score === null ? 'n/a' : item.score.toFixed(1)),
  'severity': item => item.severity?.toLowerCase() ?? 'unknown',
  'kev': item => (item.kevAddedAt ? 'yes' : 'no'),
  'epss': item => (item.epss === null ? 'n/a' : `${(item.epss * 100).toFixed(1)}%`),
  'published': item => item.publishedAt?.slice(0, 10) || 'n/a',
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
  new: item => item.event === 'new',
  updated: item => item.event === 'updated',
  relevant: item => item.verdict?.value === 'relevant',
} as const satisfies Record<string, (item: TemplateItem) => boolean>

export const templateSectionNames = Object.keys(templateSections)

// The variables and flags one kind of message can use. Alerts use `alertTemplateSpec`; the
// weekly check-in has its own (shared/checkin.ts) and runs through the same engine, so the
// checks, the escaping and the cut at the length limit are the same for both.
// `link` gives the target and label of `{{link}}`, which each channel renders itself.
export interface TemplateSpec<T> {
  variables: Record<string, (item: T) => string>
  sections: Record<string, (item: T) => boolean>
  link: (item: T) => { url: string, text: string }
}

// What the checks need: only the names.
export type TemplateNames = Pick<TemplateSpec<never>, 'variables' | 'sections'>

export const alertTemplateSpec: TemplateSpec<TemplateItem> = {
  variables: templateVariables,
  sections: templateSections,
  link: item => ({ url: item.url, text: item.id }),
}

const placeholder = /\{\{\s*([A-Za-z][\w.]*)\s*\}\}/g
const sectionTag = /\{\{\s*([#^/])\s*([A-Za-z][\w.]*)\s*\}\}/g
// An opening tag and the text up to the next closing tag of the same name. Outer sections
// are expanded first and their inner ones on the next pass; that pairs tags correctly
// because a section never sits inside one of the same name (templateProblems refuses it).
const sectionBlock = /\{\{\s*([#^])\s*([A-Za-z][\w.]*)\s*\}\}([\s\S]*?)\{\{\s*\/\s*\2\s*\}\}/g

// Placeholder names in a template that are not in the variable list.
export function unknownPlaceholders(template: string, spec: TemplateNames = alertTemplateSpec): string[] {
  const known = new Set(Object.keys(spec.variables))
  return [...new Set([...template.matchAll(placeholder)].map(m => m[1]!))].filter(name => !known.has(name))
}

// What keeps a template from being saved. `names` are placeholder or section names.
export type TemplateProblem
  = | { code: 'unknownPlaceholder', names: string[] }
    | { code: 'unknownSection', names: string[] }
    | { code: 'unclosedSection', names: [string] }
    | { code: 'strayClose', names: [string] }
    | { code: 'nestedSection', names: [string] }

export function templateProblems(template: string, spec: TemplateNames = alertTemplateSpec): TemplateProblem[] {
  const problems: TemplateProblem[] = []
  const unknown = unknownPlaceholders(template, spec)
  if (unknown.length) problems.push({ code: 'unknownPlaceholder', names: unknown })
  const sections = new Set(Object.keys(spec.sections))
  const badSections = new Set<string>()
  const open: string[] = []
  for (const [, sign, name] of template.matchAll(sectionTag)) {
    if (!sections.has(name!)) badSections.add(name!)
    // A section inside one of the same name cannot be told apart from its parent's end
    // (expandSections pairs an opening tag with the next closing tag of that name).
    if (sign !== '/' && open.includes(name!)) return [...problems, { code: 'nestedSection', names: [name!] }]
    if (sign !== '/') open.push(name!)
    else if (open.at(-1) === name) open.pop()
    else return [...problems, { code: 'strayClose', names: [name!] }]
  }
  if (badSections.size) problems.push({ code: 'unknownSection', names: [...badSections] })
  if (open.length) problems.push({ code: 'unclosedSection', names: [open.at(-1)!] })
  return problems
}

// The English sentence for a problem, for API and MCP errors.
export function templateProblemText(problem: TemplateProblem, spec: TemplateNames = alertTemplateSpec): string {
  const [first] = problem.names
  const flags = Object.keys(spec.sections)
  switch (problem.code) {
    case 'unknownPlaceholder': return `Unknown placeholder: ${problem.names.map(n => `{{${n}}}`).join(', ')}. Use one of ${Object.keys(spec.variables).map(n => `{{${n}}}`).join(', ')}`
    case 'unknownSection': return `Unknown section: ${problem.names.join(', ')}. Use one of ${flags.join(', ')}, as {{#${flags[0]}}}...{{/${flags[0]}}} or {{^${flags[0]}}}...{{/${flags[0]}}}`
    case 'unclosedSection': return `Section {{#${first}}} is not closed with {{/${first}}}`
    case 'strayClose': return `{{/${first}}} closes a section that is not open`
    case 'nestedSection': return `A ${first} section cannot open inside another ${first} section. Close it with {{/${first}}} first`
  }
}

// Keeps or drops each section's text by its flag, outermost first, so nested sections of
// different flags work; an unknown flag counts as off.
function expandSections<T>(template: string, item: T, sections: TemplateSpec<T>['sections']): string {
  let text = template
  for (let pass = 0; pass < 50; pass++) {
    const next = text.replace(sectionBlock, (_all, sign: string, name: string, body: string) => {
      const on = Object.hasOwn(sections, name) && sections[name]!(item)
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
  return renderWithSpec(alertTemplateSpec, template, item, escaping, maxLength)
}

export function renderWithSpec<T>(spec: TemplateSpec<T>, template: string, item: T, escaping: TemplateEscaping = identityEscaping, maxLength = maxTemplateLength): string {
  const text = expandSections(template, item, spec.sections)
  const pieces: string[] = []
  let last = 0
  for (const match of text.matchAll(placeholder)) {
    pieces.push(escaping.literal(text.slice(last, match.index)))
    // Own keys only: `{{constructor}}` must not reach Object.prototype.
    const name = match[1]!
    if (name === 'link' && escaping.link) {
      const link = spec.link(item)
      pieces.push(escaping.link(link.url, link.text))
    }
    else pieces.push(Object.hasOwn(spec.variables, name) ? escaping.value(spec.variables[name]!(item)) : '')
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

// Fixed alerts for the live preview in the editor and the test message, one per kind of
// alert, so every section of a template can be seen switched on and off: `kev` is a
// critical CVE CISA just added to KEV, judged relevant, `cve` a new high-severity CVE judged
// unsure and `release` a release, which has no score, severity or verdict.
export const templateSampleIds = ['kev', 'cve', 'release'] as const
export type TemplateSampleId = typeof templateSampleIds[number]

export const templateSamples: Record<TemplateSampleId, TemplateItem & { kind: 'kev' | 'cve' | 'release' }> = {
  kev: {
    kind: 'kev',
    event: 'kev',
    id: 'CVE-2026-12345',
    title: 'Remote code execution in Example Server',
    url: 'https://cve.vazac.dev/cve/CVE-2026-12345',
    summary: 'Example Server before 2.4.1 lets an unauthenticated attacker run code through a crafted request.',
    severity: 'CRITICAL',
    score: 9.8,
    epss: 0.42,
    kevAddedAt: '2026-12-16',
    publishedAt: '2026-12-02T09:15:00.000Z',
    products: ['Example vendor Example Server'],
    watchName: 'Production stack',
    matchedBy: 'product example server',
    verdict: { value: 'relevant', reason: 'It is reachable over the network, your service is exposed to the internet, and the description names no condition that limits it.' },
    insight: { summary: 'A crafted request lets an unauthenticated attacker run code on the server.' },
  },
  cve: {
    kind: 'cve',
    event: 'new',
    id: 'CVE-2026-23456',
    title: 'Path traversal in Example Library file upload',
    url: 'https://cve.vazac.dev/cve/CVE-2026-23456',
    summary: 'The upload handler of Example Library before 3.1.2 lets a signed-in user write files outside the upload folder.',
    severity: 'HIGH',
    score: 8.1,
    epss: 0.004,
    kevAddedAt: null,
    publishedAt: '2026-12-16T14:40:00.000Z',
    products: ['npm example-library'],
    watchName: 'Production stack',
    matchedBy: 'package npm example-library',
    verdict: { value: 'unsure', reason: 'There is no analysis of the CVE text yet, so nothing can rule it out.' },
    insight: null,
  },
  release: {
    kind: 'release',
    event: 'release',
    id: 'example/server v2.4.1',
    title: 'Example Server 2.4.1',
    url: 'https://github.com/example/server/releases/tag/v2.4.1',
    summary: 'Security release: fixes CVE-2026-12345 in the request parser.',
    severity: null,
    score: null,
    epss: null,
    kevAddedAt: null,
    publishedAt: '2026-12-16T18:00:00.000Z',
    products: [],
    watchName: 'Production stack',
    matchedBy: 'repo example/server',
    verdict: null,
    insight: null,
  },
}

export const sampleTemplateItem: TemplateItem = templateSamples.kev
