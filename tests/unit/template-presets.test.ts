import { describe, expect, it } from 'vitest'
import { formatSlack, formatTelegram } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'
import { presetTemplate, templatePresetIds } from '../../shared/template-presets'
import { maxTemplateLength, renderTemplate, sampleTemplateItem, unknownPlaceholders } from '../../shared/template'
import { channelTypes } from '../../shared/types'
import { templateSchema } from '../../shared/validation'

const alert = (template: string): AlertItem => ({
  kind: 'cve',
  event: 'new',
  id: 'CVE-2026-0001',
  title: 'Acme Server *bold* <b>x</b>',
  url: 'https://cve.vazac.dev/cve/CVE-2026-0001',
  summary: 'Long description',
  severity: 'HIGH',
  score: 8.1,
  epss: 0.1,
  kevAddedAt: null,
  kevDueDate: null,
  ransomware: null,
  products: ['Acme Server'],
  cveIds: [],
  watchName: 'Prod',
  matchedBy: 'keyword acme',
  publishedAt: null,
  template,
})

describe('template presets', () => {
  it('every preset is a valid template for every channel type', () => {
    for (const id of templatePresetIds) {
      for (const type of channelTypes) {
        const text = presetTemplate(id, type)
        expect(unknownPlaceholders(text), `${id} on ${type}`).toEqual([])
        expect(text.length).toBeLessThanOrEqual(maxTemplateLength)
        expect(templateSchema.safeParse(text).success).toBe(true)
        expect(renderTemplate(text, sampleTemplateItem)).not.toContain('{{')
      }
    }
  })

  it('uses Slack bold on Slack, markdown bold on Discord and Teams, nothing on Telegram and webhooks', () => {
    expect(presetTemplate('detailed', 'slack')).toContain('*Severity:*')
    expect(presetTemplate('detailed', 'slack')).not.toContain('**')
    expect(presetTemplate('detailed', 'discord')).toContain('**Severity:**')
    expect(presetTemplate('detailed', 'teams')).toContain('**Severity:**')
    expect(presetTemplate('detailed', 'telegram')).not.toContain('*')
    expect(presetTemplate('detailed', 'webhook')).not.toContain('*')
  })

  it('Slack: the preset bold survives and values stay escaped', () => {
    const json = JSON.stringify(formatSlack([alert(presetTemplate('detailed', 'slack'))]))
    expect(json).toContain('*Severity:* high (CVSS 8.1)')
    expect(json).toContain('Acme Server *bold* &lt;b&gt;x&lt;/b&gt;')
  })

  it('Telegram: a preset renders as plain text with no stray markup', () => {
    const text = formatTelegram([alert(presetTemplate('compact', 'telegram'))])
    expect(text).toContain('high | CVSS 8.1 | EPSS 10.0% | KEV no')
  })
})
