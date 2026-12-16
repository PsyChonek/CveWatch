import { describe, expect, it } from 'vitest'
import { formatDiscord, formatSlack, formatTeams, formatTelegram, formatWebhook } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'
import { identityEscaping, renderTemplate, sampleTemplateItem, templateVariableNames, templateVariables, unknownPlaceholders } from '../../shared/template'
import type { TemplateItem } from '../../shared/template'
import { channelRouteSchema, templateSchema } from '../../shared/validation'

const item: TemplateItem = { ...sampleTemplateItem }

const alert = (over: Partial<AlertItem> = {}): AlertItem => ({
  kind: 'kev',
  id: 'CVE-2026-0001',
  title: 'Bad <b>bug</b> & [click](https://evil.example) *bold*',
  url: 'https://cve.vazac.dev/cve/CVE-2026-0001',
  summary: 'Long description',
  severity: 'CRITICAL',
  score: 9.8,
  epss: 0.5,
  kevAddedAt: '2026-12-16',
  kevDueDate: null,
  ransomware: null,
  products: ['Acme Server'],
  cveIds: [],
  watchName: 'Prod',
  matchedBy: 'keyword acme',
  publishedAt: null,
  template: null,
  ...over,
})

describe('renderTemplate', () => {
  it('fills every variable in the list', () => {
    const text = templateVariableNames.map(name => `${name}={{${name}}}`).join('\n')
    const out = renderTemplate(text, item)
    expect(out).not.toContain('{{')
    expect(out).toContain('id=CVE-2026-12345')
    expect(out).toContain('score=9.8')
    expect(out).toContain('severity=critical')
    expect(out).toContain('kev=yes')
    expect(out).toContain('epss=42.0%')
    expect(out).toContain('watch=Production stack')
    expect(out).toContain('matchedBy=product example server')
  })

  it('has the variables the roadmap names', () => {
    for (const name of ['id', 'score', 'severity', 'title', 'url', 'watch', 'matchedBy', 'kev', 'epss']) {
      expect(templateVariableNames).toContain(name)
    }
  })

  it('allows spaces inside the braces', () => {
    expect(renderTemplate('{{ id }} / {{  score}}', item)).toBe('CVE-2026-12345 / 9.8')
  })

  it('reads missing data as n/a or unknown instead of leaving a gap', () => {
    const bare = { ...item, score: null, severity: null, epss: null, kevAddedAt: null, products: [] }
    expect(renderTemplate('{{score}} {{severity}} {{epss}} {{kev}}', bare)).toBe('n/a unknown n/a no')
  })

  it('falls back to the description when a CVE has no title', () => {
    expect(templateVariables.title({ ...item, title: '', summary: 'Only a description' })).toBe('Only a description')
  })

  it('renders an unknown placeholder as nothing', () => {
    expect(renderTemplate('a{{nope}}b {{insight.summary}}c', item)).toBe('ab c')
  })

  it('does not run anything: no nesting, no code, no recursion into values', () => {
    const tricky = { ...item, title: '{{id}}' }
    expect(renderTemplate('{{title}}', tricky)).toBe('{{id}}')
    expect(renderTemplate('{{ id.toString() }} {{#each x}}', item)).toBe('{{ id.toString() }} {{#each x}}')
    expect(renderTemplate('${process.env.HOME} {{constructor}}{{toString}}{{hasOwnProperty}}', item)).toBe('${process.env.HOME} ')
  })

  it('escapes values but leaves the template text to the escaping rules', () => {
    const escaping = { value: (t: string) => t.replace(/</g, '&lt;'), literal: (t: string) => t }
    expect(renderTemplate('<i>{{title}}</i>', { ...item, title: '<b>x' }, escaping)).toBe('<i>&lt;b>x</i>')
  })

  it('cuts on whole pieces and ends with an ellipsis', () => {
    const out = renderTemplate('{{title}} {{description}} {{description}}', item, identityEscaping, 120)
    expect(out.length).toBeLessThanOrEqual(120)
    expect(out.endsWith('...')).toBe(true)
  })

  it('never cuts inside an escape sequence', () => {
    const escaping = { value: (t: string) => t.replace(/&/g, '&amp;'), literal: (t: string) => t }
    const out = renderTemplate('{{title}}{{title}}', { ...item, title: '&'.repeat(10) }, escaping, 30)
    expect(out.replace(/&amp;/g, '')).not.toMatch(/&/)
  })
})

describe('unknownPlaceholders', () => {
  it('lists each unknown name once', () => {
    expect(unknownPlaceholders('{{id}} {{foo}} {{foo}} {{ bar.baz }}')).toEqual(['foo', 'bar.baz'])
    expect(unknownPlaceholders('plain text {not a placeholder}')).toEqual([])
  })
})

describe('templateSchema', () => {
  it('turns blank into null and trims', () => {
    expect(templateSchema.parse('   ')).toBeNull()
    expect(templateSchema.parse(null)).toBeNull()
    expect(templateSchema.parse(undefined)).toBeNull()
    expect(templateSchema.parse('  {{id}}  ')).toBe('{{id}}')
  })

  it('refuses an unknown placeholder and says which', () => {
    const result = templateSchema.safeParse('{{id}} {{idd}}')
    expect(result.success).toBe(false)
    expect(JSON.stringify(result.error?.issues)).toContain('{{idd}}')
  })

  it('caps the length', () => {
    expect(templateSchema.safeParse('x'.repeat(1001)).success).toBe(false)
    expect(templateSchema.safeParse('x'.repeat(1000)).success).toBe(true)
  })
})

describe('channelRouteSchema', () => {
  const channelId = '2c0a8d5e-3f55-4a0d-9d0a-7a6f4f0f6c11'

  it('defaults to no conditions and no template', () => {
    expect(channelRouteSchema.parse({ channelId })).toEqual({ channelId, conditions: [], template: null })
  })

  it('validates conditions with the engine rules', () => {
    expect(channelRouteSchema.safeParse({ channelId, conditions: [{ field: 'severity', op: 'gte', value: 'high' }] }).success).toBe(true)
    expect(channelRouteSchema.safeParse({ channelId, conditions: [{ field: 'kev', op: 'gte', value: true }] }).success).toBe(false)
    expect(channelRouteSchema.safeParse({ channelId, conditions: [{ field: 'verdict', op: 'eq', value: 'x' }] }).success).toBe(false)
  })
})

describe('channel formats with a template', () => {
  const templated = alert({ template: 'CVSS {{score}} on {{products}}: {{title}}' })

  it('keeps the plain format when there is no template', () => {
    expect(JSON.stringify(formatSlack([alert()]))).toContain('Affects')
    expect(formatTelegram([alert()])).toContain('Watch: Prod')
  })

  it('Slack: headline stays, the text replaces title and facts, markup is escaped', () => {
    const json = JSON.stringify(formatSlack([templated]))
    expect(json).toContain('CVSS 9.8 on Acme Server: Bad &lt;b&gt;bug&lt;/b&gt; &amp;')
    expect(json).toContain('Actively exploited')
    expect(json).not.toContain('Affects')
    expect(json).not.toContain('<b>bug')
  })

  it('Slack: a mention in the template text is not live', () => {
    const json = JSON.stringify(formatSlack([alert({ template: '<!channel> {{id}}' })]))
    expect(json).toContain('&lt;!channel&gt;')
    expect(json).not.toContain('<!channel>')
  })

  it('Telegram: HTML in a value or in the template text cannot break the message', () => {
    const text = formatTelegram([alert({ template: 'a < b {{title}}' })])
    expect(text).toContain('a &lt; b Bad &lt;b&gt;bug&lt;/b&gt; &amp;')
    expect(text).not.toMatch(/<(?!\/?(b|a)[ >])/)
    expect(text).not.toContain('Watch: Prod')
  })

  it('Telegram: drops whole alerts that do not fit instead of cutting a tag', () => {
    const many = Array.from({ length: 10 }, (_, n) => alert({ id: `CVE-2026-${1000 + n}`, template: 'x'.repeat(590) }))
    const text = formatTelegram(many)
    expect(text.length).toBeLessThanOrEqual(4000)
    expect(text).toMatch(/and \d+ more$/)
    expect((text.match(/<b>/g) ?? []).length).toBe((text.match(/<\/b>/g) ?? []).length)
  })

  it('Discord: the description is the text, markdown in values is neutralised, no fact fields', () => {
    const [embed] = formatDiscord([templated]).embeds
    expect(embed!.description).toContain('CVSS 9.8 on Acme Server:')
    expect(embed!.description).toContain('\\[click\\]')
    expect(embed!.description).toContain('\\*bold\\*')
    expect(embed!.fields).toBeUndefined()
    expect(embed!.title).toContain('CVE-2026-0001')
  })

  it('Discord: facts stay when there is no template', () => {
    expect(formatDiscord([alert()]).embeds[0]!.fields?.length).toBeGreaterThan(0)
  })

  it('Teams: the text replaces the summary and fact set', () => {
    const body = formatTeams([templated]).attachments[0]!.content.body as { type: string, text?: string }[]
    expect(body.some(b => b.type === 'FactSet')).toBe(false)
    expect(body.some(b => b.text?.startsWith('CVSS 9.8'))).toBe(true)
  })

  it('an empty render falls back to the built-in text', () => {
    const empty = alert({ template: '{{insight.summary}}' })
    expect(JSON.stringify(formatSlack([empty]))).toContain('Affects')
    expect(formatDiscord([empty]).embeds[0]!.fields).toBeDefined()
    expect(formatTelegram([empty])).toContain('Watch: Prod')
  })

  it('webhook: the payload stays whole and a template only adds `text`', () => {
    const payload = formatWebhook([templated, alert({ id: 'CVE-2026-0002' })])
    const [first, second] = payload.items as Record<string, unknown>[]
    expect(first).toMatchObject({ id: 'CVE-2026-0001', score: 9.8, products: ['Acme Server'], watchName: 'Prod' })
    expect(first!.text).toBe('CVSS 9.8 on Acme Server: Bad <b>bug</b> & [click](https://evil.example) *bold*')
    expect(first).not.toHaveProperty('template')
    expect(second).not.toHaveProperty('text')
    expect(second).not.toHaveProperty('template')
  })
})
