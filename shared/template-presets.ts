// Ready-made message texts a user can pick in the route editor and then edit. Picking one
// only fills the text field: what is saved is the user's own text, so changing a preset
// here never rewrites a message someone already saved.
//
// Bodies are English like the headline and facts the server writes around them. Names and
// descriptions are in the locale files under `route.preset.<id>`.
//
// Bold is written per channel type because each one reads different markup. Slack takes
// `*x*` in mrkdwn, Discord and Teams take `**x**`, and Telegram and webhooks get plain text:
// Telegram escapes the template's own text, so markup there would show up as characters.

import type { ChannelType } from './types'

type Bold = (text: string) => string

const boldFor: Record<ChannelType, Bold> = {
  slack: text => `*${text}*`,
  discord: text => `**${text}**`,
  teams: text => `**${text}**`,
  telegram: text => text,
  webhook: text => text,
}

const presetBodies = {
  compact: (b: Bold) => [
    `${b('{{severity}}')} | CVSS {{score}} | EPSS {{epss}} | KEV {{kev}}`,
    '{{title}}',
  ],
  detailed: (b: Bold) => [
    '{{title}}',
    '{{description}}',
    `${b('Severity:')} {{severity}} (CVSS {{score}})`,
    `${b('Exploit odds (EPSS):')} {{epss}}`,
    `${b('Known exploited:')} {{kev}}`,
    `${b('Affects:')} {{products}}`,
    `${b('Watch:')} {{watch}} ({{matchedBy}})`,
  ],
  triage: (b: Bold) => [
    `${b('Relevance:')} {{verdict}}`,
    '{{verdict.reason}}',
    '{{insight.summary}}',
    `CVSS {{score}}, EPSS {{epss}}, KEV {{kev}}`,
  ],
  action: (b: Bold) => [
    `${b('{{severity}}')} in {{products}} (CVSS {{score}}, KEV {{kev}})`,
    '{{title}}',
    `${b('Next step:')} check whether {{watch}} runs an affected version and patch or reply with the reason it does not apply.`,
  ],
} as const satisfies Record<string, (bold: Bold) => string[]>

export type TemplatePresetId = keyof typeof presetBodies

export const templatePresetIds = Object.keys(presetBodies) as TemplatePresetId[]

export function presetTemplate(id: TemplatePresetId, channelType: ChannelType): string {
  return presetBodies[id](boldFor[channelType]).join('\n')
}
