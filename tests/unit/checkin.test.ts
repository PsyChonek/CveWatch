import { describe, expect, it } from 'vitest'
import { formatCheckin } from '../../server/utils/channels'
import { checkinProblems, checkinSamples, checkinStyle, checkinStyleIds, checkinTemplateFor, renderCheckin, tidyCheckin } from '../../shared/checkin'
import type { CheckinData } from '../../shared/checkin'
import { channelTypes } from '../../shared/types'
import { channelPatchSchema, checkinTestSchema } from '../../shared/validation'

const busy = checkinSamples.busy
const quiet = checkinSamples.quiet

describe('check-in styles', () => {
  it('use only known placeholders and flags on every channel type', () => {
    for (const id of checkinStyleIds) {
      for (const type of channelTypes) expect(checkinProblems(checkinStyle(id, type)), `${id} on ${type}`).toEqual([])
    }
  })

  it('write bold in each channel\'s own markup', () => {
    expect(checkinStyle('plain', 'slack')).toContain('*CVEWatch weekly check-in*')
    expect(checkinStyle('plain', 'discord')).toContain('**CVEWatch weekly check-in**')
    expect(checkinStyle('plain', 'telegram')).not.toContain('*')
  })

  it('fall back to the plain style when a channel has no text', () => {
    expect(checkinTemplateFor(null, 'slack')).toBe(checkinStyle('plain', 'slack'))
    expect(checkinTemplateFor('  ', 'slack')).toBe(checkinStyle('plain', 'slack'))
    expect(checkinTemplateFor('Hi {{alerts}}', 'slack')).toBe('Hi {{alerts}}')
  })
})

describe('renderCheckin', () => {
  it('fills the numbers and switches sections by the week', () => {
    const template = '{{alertsText}} ({{critical}} critical){{#quiet}} quiet{{/quiet}}{{#stale}} stale: {{stale}}{{/stale}}{{#healthy}} healthy{{/healthy}}'
    expect(renderCheckin(template, busy)).toBe('9 alerts (2 critical) stale: ghsa')
    expect(renderCheckin(template, quiet)).toBe('0 alerts (0 critical) quiet healthy')
    expect(renderCheckin('{{watchesText}}', { ...busy, watches: 1 })).toBe('1 watch')
  })

  it('reads health from the stale sources', () => {
    expect(renderCheckin('{{health}}', busy)).toBe('Stale sources: ghsa')
    expect(renderCheckin('{{health}}', quiet)).toBe('All sources healthy')
  })

  it('drops the lines a section emptied', () => {
    const text = tidyCheckin(renderCheckin(checkinStyle('report', 'slack'), quiet))
    expect(text).not.toMatch(/\n{3,}/)
    expect(text).not.toContain('need a decision')
    expect(tidyCheckin(renderCheckin(checkinStyle('report', 'slack'), busy))).toContain('need a decision')
  })

  it('refuses alert placeholders and unknown flags', () => {
    expect(checkinProblems('{{title}}')).toEqual([{ code: 'unknownPlaceholder', names: ['title'] }])
    expect(checkinProblems('{{#kev}}x{{/kev}}{{#nope}}y{{/nope}}')).toEqual([{ code: 'unknownSection', names: ['nope'] }])
  })
})

describe('formatCheckin', () => {
  // A channel name is the team's own text and still escaped.
  const data: CheckinData = { ...busy, channel: '<!channel> & *x*' }

  it('escapes values for Slack and links {{link}}', () => {
    const payload = formatCheckin('slack', '*{{channel}}* {{link}}', data) as { text: string, blocks: { text: { text: string } }[] }
    expect(payload.blocks[0]!.text.text).toBe(`*&lt;!channel&gt; &amp; *x** <${busy.url}|Open CVEWatch>`)
  })

  it('escapes HTML for Telegram, including the template text', () => {
    expect(formatCheckin('telegram', '<b>{{channel}}</b>', data)).toBe('&lt;b&gt;&lt;!channel&gt; &amp; *x*&lt;/b&gt;')
  })

  it('keeps the webhook payload shape and adds the numbers', () => {
    const payload = formatCheckin('webhook', '{{alerts}} alerts, {{link}}', busy) as Record<string, unknown>
    expect(payload).toMatchObject({ event: 'digest', message: `9 alerts, Open CVEWatch (${busy.url})`, items: [], checkin: busy })
  })

  it('stays inside Discord\'s message limit', () => {
    const long = `${'{{channel}} '.repeat(80)}`
    const payload = formatCheckin('discord', long, { ...busy, channel: 'x'.repeat(100) }) as { content: string }
    expect(payload.content.length).toBeLessThanOrEqual(2000)
  })

  it('never sends an empty message', () => {
    const payload = formatCheckin('discord', '{{#quiet}}only quiet{{/quiet}}', busy) as { content: string }
    expect(payload.content).toBe('CVEWatch weekly check-in')
  })
})

describe('check-in validation', () => {
  it('checks the text against the check-in placeholders', () => {
    expect(channelPatchSchema.safeParse({ checkinTemplate: '{{alerts}} {{#quiet}}q{{/quiet}}' }).success).toBe(true)
    expect(channelPatchSchema.safeParse({ checkinTemplate: '{{title}}' }).success).toBe(false)
    expect(channelPatchSchema.parse({ checkinTemplate: '  ' }).checkinTemplate).toBeNull()
    expect(channelPatchSchema.parse({ name: 'x' }).checkinTemplate).toBeUndefined()
    expect(checkinTestSchema.safeParse({ sample: 'busy' }).success).toBe(true)
    expect(checkinTestSchema.safeParse({ sample: 'kev' }).success).toBe(false)
  })
})
