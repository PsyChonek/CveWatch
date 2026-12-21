// The weekly check-in message of a channel (`channels.checkin_template`). It runs through
// the template engine of shared/template.ts with its own variables and flags, so a team can
// pick one of the styles below and change it like an alert text. Null in the column means
// the `plain` style.
//
// Every value is a count or a name we computed, never CVE text, but it is escaped per
// channel like everything else.

import { maxTemplateLength, renderWithSpec, templateProblems, templateProblemText } from './template'
import type { TemplateEscaping, TemplateProblem, TemplateSpec } from './template'
import type { ChannelType } from './types'

export interface CheckinData {
  channel: string
  // The covered week as YYYY-MM-DD, `from` inclusive, `to` the day of the check-in.
  from: string
  to: string
  // Vulnerability records ingested in the week, all sources.
  records: number
  // Entries CISA added to KEV in the week.
  newKev: number
  // Alerts sent to this channel in the week, and how many of them were critical or high.
  alerts: number
  critical: number
  high: number
  // Enabled watches that send to this channel.
  watches: number
  // Upstream sources that have not updated in time.
  stale: string[]
  // The team's dashboard in the web app.
  url: string
}

function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

export const checkinVariables = {
  channel: d => d.channel,
  from: d => d.from,
  to: d => d.to,
  records: d => String(d.records),
  newKev: d => String(d.newKev),
  alerts: d => String(d.alerts),
  alertsText: d => count(d.alerts, 'alert', 'alerts'),
  critical: d => String(d.critical),
  high: d => String(d.high),
  watches: d => String(d.watches),
  watchesText: d => count(d.watches, 'watch', 'watches'),
  stale: d => (d.stale.length ? d.stale.join(', ') : 'none'),
  health: d => (d.stale.length ? `Stale sources: ${d.stale.join(', ')}` : 'All sources healthy'),
  url: d => d.url,
  // Plain text where the channel has no link syntax (webhook); chat channels link it.
  link: d => `Open CVEWatch (${d.url})`,
} as const satisfies Record<string, (data: CheckinData) => string>

export const checkinVariableNames = Object.keys(checkinVariables)

export const checkinSections = {
  healthy: d => d.stale.length === 0,
  stale: d => d.stale.length > 0,
  quiet: d => d.alerts === 0,
  alerts: d => d.alerts > 0,
  critical: d => d.critical > 0,
  high: d => d.high > 0,
  kev: d => d.newKev > 0,
} as const satisfies Record<string, (data: CheckinData) => boolean>

export const checkinSectionNames = Object.keys(checkinSections)

export const checkinTemplateSpec: TemplateSpec<CheckinData> = {
  variables: checkinVariables,
  sections: checkinSections,
  link: d => ({ url: d.url, text: 'Open CVEWatch' }),
}

export function checkinProblems(template: string): TemplateProblem[] {
  return templateProblems(template, checkinTemplateSpec)
}

export function checkinProblemText(problem: TemplateProblem): string {
  return templateProblemText(problem, checkinTemplateSpec)
}

export function renderCheckin(template: string, data: CheckinData, escaping?: TemplateEscaping, maxLength = maxTemplateLength * 2): string {
  return renderWithSpec(checkinTemplateSpec, template, data, escaping, maxLength)
}

// Styles a team can pick and then edit. Picking one only fills the text field, so changing a
// style here never rewrites a saved text. Bold is written per channel type like the alert
// presets (shared/template-presets.ts): Slack `*x*`, Discord and Teams `**x**`, Telegram and
// webhooks plain. Emoji are Unicode so they show on every service.
type Bold = (text: string) => string

const boldFor: Record<ChannelType, Bold> = {
  slack: text => `*${text}*`,
  discord: text => `**${text}**`,
  teams: text => `**${text}**`,
  telegram: text => text,
  webhook: text => text,
}

const styleBodies = {
  plain: (b: Bold) => [
    b('CVEWatch weekly check-in'),
    '{{from}} to {{to}}',
    '',
    `${b('Alerts sent here:')} {{alerts}} ({{critical}} critical, {{high}} high)`,
    `${b('Records processed:')} {{records}}`,
    `${b('Added to CISA KEV:')} {{newKev}}`,
    `${b('Watches sending here:')} {{watches}}`,
    `${b('Sources:')} {{#healthy}}all healthy{{/healthy}}{{#stale}}behind: {{stale}}{{/stale}}`,
    '',
    '{{link}}',
  ],
  emoji: (b: Bold) => [
    `\u{1F6E1}\u{FE0F} ${b('CVEWatch weekly check-in')}  |  {{from}} to {{to}}`,
    '',
    '{{#quiet}}\u{1F634} A quiet week: no alerts for this channel.{{/quiet}}{{#alerts}}\u{1F4E8} {{alertsText}} sent here{{/alerts}}{{#critical}}  |  \u{1F6A8} {{critical}} critical{{/critical}}{{#high}}  |  \u{1F525} {{high}} high{{/high}}',
    '\u{1F4DA} {{records}} vulnerability records processed',
    '{{#kev}}\u{1F480} {{newKev}} added to CISA KEV this week{{/kev}}{{^kev}}\u{1F480} Nothing new on CISA KEV{{/kev}}',
    '\u{1F440} {{watchesText}} on duty',
    '{{#healthy}}\u{2705} All sources healthy{{/healthy}}{{#stale}}\u{26A0}\u{FE0F} Stale sources: {{stale}}{{/stale}}',
    '',
    '\u{1F449} {{link}}',
  ],
  compact: (b: Bold) => [
    `${b('CVEWatch check-in')}: {{alertsText}} ({{critical}} critical), {{records}} records, {{newKev}} new KEV. {{health}}.`,
  ],
  report: (b: Bold) => [
    b('Weekly vulnerability report: {{channel}}'),
    'Week {{from}} to {{to}}',
    '',
    b('This channel'),
    '{{#quiet}}No alerts this week. Your watches matched nothing.{{/quiet}}{{#alerts}}{{alertsText}}: {{critical}} critical, {{high}} high.{{/alerts}}',
    '{{#critical}}Critical alerts need a decision: patch or record why they do not apply.{{/critical}}',
    '',
    b('The wider picture'),
    '{{records}} vulnerability records processed, {{newKev}} added to CISA KEV.',
    '',
    b('Health'),
    '{{health}}. {{watchesText}} send to this channel.',
    '{{link}}',
  ],
} as const satisfies Record<string, (bold: Bold) => string[]>

export type CheckinStyleId = keyof typeof styleBodies

export const checkinStyleIds = Object.keys(styleBodies) as CheckinStyleId[]

// Blank lines a section left empty are dropped later (tidyCheckin), so a style can keep
// optional lines on their own.
export function checkinStyle(id: CheckinStyleId, channelType: ChannelType): string {
  return styleBodies[id](boldFor[channelType]).join('\n')
}

// What the channel gets when it has no text of its own.
export function checkinTemplateFor(stored: string | null, channelType: ChannelType): string {
  return stored?.trim() || checkinStyle('plain', channelType)
}

// A line a section emptied would leave a hole; runs of blank lines become one.
export function tidyCheckin(text: string): string {
  return text.replace(/[ \t]+$/gm, '').replace(/\n{3,}/g, '\n\n').trim()
}

// Fixed weeks for the preview and the test message: a busy one with a stale source and a
// quiet one where everything is fine, so both sides of every flag can be seen.
export const checkinSampleIds = ['busy', 'quiet'] as const
export type CheckinSampleId = typeof checkinSampleIds[number]

export const checkinSamples: Record<CheckinSampleId, CheckinData> = {
  busy: {
    channel: 'security-alerts',
    from: '2026-12-14',
    to: '2026-12-21',
    records: 1184,
    newKev: 6,
    alerts: 9,
    critical: 2,
    high: 5,
    watches: 4,
    stale: ['ghsa'],
    url: 'https://cve.vazac.dev/app',
  },
  quiet: {
    channel: 'security-alerts',
    from: '2026-12-14',
    to: '2026-12-21',
    records: 972,
    newKev: 0,
    alerts: 0,
    critical: 0,
    high: 0,
    watches: 4,
    stale: [],
    url: 'https://cve.vazac.dev/app',
  },
}
