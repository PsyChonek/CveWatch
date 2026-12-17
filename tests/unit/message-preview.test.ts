import { describe, expect, it } from 'vitest'
import { previewSpans } from '../../shared/message-preview'
import { presetTemplate } from '../../shared/template-presets'
import { renderTemplate, sampleTemplateItem } from '../../shared/template'

describe('previewSpans', () => {
  it('Slack: reads mrkdwn bold, italic, strike and code', () => {
    expect(previewSpans('*Severity:* high, _maybe_ ~old~ `x<y`', 'slack')).toEqual([
      { text: 'Severity:', style: 'bold' },
      { text: ' high, ' },
      { text: 'maybe', style: 'italic' },
      { text: ' ' },
      { text: 'old', style: 'strike' },
      { text: ' ' },
      { text: 'x<y', style: 'code' },
    ])
  })

  it('Slack: markers inside words, around spaces or doubled stay literal', () => {
    for (const text of ['a*b*c', '* not bold *', 'snake_case_name', '**double**']) {
      expect(previewSpans(text, 'slack').every(s => !s.style), text).toBe(true)
    }
  })

  it('Discord and Teams: read markdown and its backslash escapes', () => {
    for (const type of ['discord', 'teams'] as const) {
      expect(previewSpans('**Bold** *it* ~~gone~~ \\*literal\\*', type)).toEqual([
        { text: 'Bold', style: 'bold' },
        { text: ' ' },
        { text: 'it', style: 'italic' },
        { text: ' ' },
        { text: 'gone', style: 'strike' },
        { text: ' *literal*' },
      ])
    }
  })

  it('Telegram and webhooks: the text as typed', () => {
    for (const type of ['telegram', 'webhook'] as const) {
      expect(previewSpans('*a* **b** <b>c</b>', type)).toEqual([{ text: '*a* **b** <b>c</b>' }])
    }
  })

  it('keeps every character outside the markers, newlines included', () => {
    const text = 'line one\n*two* and\nthree'
    expect(previewSpans(text, 'slack').map(s => s.text).join('')).toBe('line one\ntwo and\nthree')
    expect(previewSpans('', 'slack')).toEqual([])
  })

  it('shows the preset labels bold on each channel with bold markup', () => {
    for (const type of ['slack', 'discord', 'teams'] as const) {
      const spans = previewSpans(renderTemplate(presetTemplate('detailed', type), sampleTemplateItem), type)
      expect(spans).toContainEqual({ text: 'Severity:', style: 'bold' })
      expect(spans.map(s => s.text).join('')).not.toContain('*')
    }
  })
})
