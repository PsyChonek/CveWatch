import { describe, expect, it } from 'vitest'
import { formatDiscord, formatSlack, formatTeams, formatTelegram, formatWebhook } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'
import { identityEscaping, renderTemplate, sampleTemplateItem, templateProblems, templateSamples, templateVariableNames, templateVariables, unknownPlaceholders } from '../../shared/template'
import type { TemplateItem } from '../../shared/template'
import { channelRouteSchema, templateSchema } from '../../shared/validation'

const item: TemplateItem = { ...sampleTemplateItem }

const insightOf = (summary: string): NonNullable<AlertItem['insight']> => ({
  summary,
  attackPath: 'network',
  flags: { localOnly: false, requiresAuth: null, requiresAdmin: null, requiresUserInteraction: null, requiresNonDefaultConfig: null, requiresFeature: [], component: '' },
  conflict: false,
  model: 'claude-test',
  aiGenerated: true,
})

const alert = (over: Partial<AlertItem> = {}): AlertItem => ({
  kind: 'kev',
  event: 'kev',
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
    expect(renderTemplate('a{{nope}}b {{insight.nope}}c', item)).toBe('ab c')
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

describe('verdict and insight variables', () => {
  const verdict = { value: 'not_relevant', reason: 'Needs a local shell, and untrusted people have none.' }
  const insight = { summary: 'A local user can read other users files.' }

  it('names them in the list, so a template that uses them validates', () => {
    for (const name of ['verdict', 'verdict.reason', 'insight.summary']) expect(templateVariableNames).toContain(name)
    expect(unknownPlaceholders('{{verdict}} {{verdict.reason}} {{insight.summary}}')).toEqual([])
    expect(templateSchema.safeParse('{{verdict}}: {{verdict.reason}}').success).toBe(true)
  })

  it('reads the verdict as words and the reason as text', () => {
    expect(renderTemplate('{{verdict}} / {{verdict.reason}} / {{insight.summary}}', { ...item, verdict, insight }))
      .toBe('not relevant / Needs a local shell, and untrusted people have none. / A local user can read other users files.')
    expect(renderTemplate('{{verdict}}', { ...item, verdict: { value: 'relevant', reason: '' } })).toBe('relevant')
    expect(renderTemplate('{{verdict}}', { ...item, verdict: { value: 'unsure', reason: '' } })).toBe('unsure')
  })

  it('says unknown or nothing before there is a verdict or an insight', () => {
    expect(renderTemplate('{{verdict}}|{{verdict.reason}}|{{insight.summary}}', { ...item, verdict: null, insight: null })).toBe('unknown||')
    expect(renderTemplate('{{verdict}}|{{verdict.reason}}|{{insight.summary}}', { ...item, verdict: undefined, insight: undefined })).toBe('unknown||')
  })

  it('caps the model text, so one long summary cannot take the whole message', () => {
    const long = { ...item, verdict: { value: 'unsure', reason: 'r'.repeat(2000) }, insight: { summary: 's'.repeat(2000) } }
    expect(templateVariables['verdict.reason'](long).length).toBeLessThanOrEqual(300)
    expect(templateVariables['insight.summary'](long).length).toBeLessThanOrEqual(280)
  })

  it('escapes them like any other value, for every channel', () => {
    const evil = { ...item, verdict: { value: 'unsure', reason: '<b>x</b> [a](https://evil.example)' }, insight: { summary: '<!channel> *bold* & more' } }
    const text = '{{verdict.reason}} {{insight.summary}}'
    const slack = JSON.stringify(formatSlack([alert({ template: text, verdict: { value: 'unsure', rule: 'no_rule', reason: evil.verdict.reason, facts: [] }, insight: { ...insightOf(evil.insight.summary) } })]))
    expect(slack).toContain('&lt;b&gt;x&lt;/b&gt;')
    expect(slack).toContain('&lt;!channel&gt;')
    expect(slack).not.toContain('<!channel>')
    const telegram = formatTelegram([alert({ template: text, insight: insightOf(evil.insight.summary) })])
    expect(telegram).toContain('&lt;!channel&gt;')
    expect(telegram).not.toContain('<!channel>')
    const discord = formatDiscord([alert({ template: text, insight: insightOf(evil.insight.summary) })]).embeds[0]!.description
    expect(discord).toContain('\\*bold\\*')
  })
})

describe('sections', () => {
  const kev = { ...item, kevAddedAt: '2026-12-16', severity: 'CRITICAL' }
  const plain = { ...item, kevAddedAt: null, severity: 'MEDIUM' }

  it('keeps a section only when its flag holds, and an inverted one only when it does not', () => {
    const text = '{{#kev}}EXPLOITED {{/kev}}{{^kev}}new {{/kev}}{{id}}'
    expect(renderTemplate(text, kev)).toBe('EXPLOITED CVE-2026-12345')
    expect(renderTemplate(text, plain)).toBe('new CVE-2026-12345')
  })

  it('nests sections of different flags', () => {
    const text = '{{#kev}}kev{{#critical}} critical{{/critical}}{{/kev}}'
    expect(renderTemplate(text, kev)).toBe('kev critical')
    expect(renderTemplate(text, { ...kev, severity: 'HIGH' })).toBe('kev')
    expect(renderTemplate(text, plain)).toBe('')
  })

  it('never expands a section tag that arrives inside a value', () => {
    expect(renderTemplate('{{title}}', { ...plain, title: '{{#kev}}x{{/kev}}' })).toBe('{{#kev}}x{{/kev}}')
  })

  it('reports unknown flags, unclosed and stray tags', () => {
    expect(templateProblems('{{#kev}}a{{/kev}} {{^critical}}b{{/critical}}')).toEqual([])
    expect(templateProblems('{{#nope}}a{{/nope}}')).toEqual([{ code: 'unknownSection', names: ['nope'] }])
    expect(templateProblems('{{#kev}}a')).toEqual([{ code: 'unclosedSection', names: ['kev'] }])
    expect(templateProblems('a{{/kev}}')).toEqual([{ code: 'strayClose', names: ['kev'] }])
    expect(templateProblems('{{#kev}}{{#high}}x{{/kev}}{{/high}}')).toEqual([{ code: 'strayClose', names: ['kev'] }])
  })

  it('refuses a section inside one of the same name, which cannot render right', () => {
    expect(templateProblems('{{#kev}}A{{^kev}}B{{/kev}}C{{/kev}}')).toEqual([{ code: 'nestedSection', names: ['kev'] }])
    expect(templateProblems('{{#kev}}{{#high}}{{#kev}}x{{/kev}}{{/high}}{{/kev}}')).toEqual([{ code: 'nestedSection', names: ['kev'] }])
    // Side by side is fine, and so is nesting of different flags.
    expect(templateProblems('{{#kev}}A{{/kev}}{{^kev}}B{{/kev}}')).toEqual([])
    expect(templateProblems('{{#kev}}{{^high}}x{{/high}}{{/kev}}')).toEqual([])
  })

  it('expands nested sections of different flags on each sample', () => {
    const text = '{{#kev}}K{{#critical}}C{{/critical}}{{/kev}}{{^kev}}N{{^scored}}U{{/scored}}{{/kev}}'
    expect(renderTemplate(text, templateSamples.kev)).toBe('KC')
    expect(renderTemplate(text, templateSamples.cve)).toBe('N')
    expect(renderTemplate(text, templateSamples.release)).toBe('NU')
  })
})

describe('{{link}}', () => {
  it('renders as a link in each chat syntax and as text with the URL in a webhook', () => {
    const linked = alert({ template: 'See {{link}}' })
    expect(JSON.stringify(formatSlack([linked]))).toContain('See <https://cve.vazac.dev/cve/CVE-2026-0001|CVE-2026-0001>')
    expect(formatTelegram([linked])).toContain('See <a href="https://cve.vazac.dev/cve/CVE-2026-0001">CVE-2026-0001</a>')
    expect(formatDiscord([linked]).embeds[0]!.description).toBe('See [CVE-2026-0001](https://cve.vazac.dev/cve/CVE-2026-0001)')
    expect((formatWebhook([linked]).items[0] as { text: string }).text).toBe('See CVE-2026-0001 (https://cve.vazac.dev/cve/CVE-2026-0001)')
  })

  it('falls back to the bare id when the URL is not safe to link', () => {
    const odd = alert({ template: '{{link}}', url: 'https://x.example/a>b|c' })
    expect(JSON.stringify(formatSlack([odd]))).not.toContain('<https://x.example')
    expect(formatTelegram([odd])).not.toContain('href="https://x.example')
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
    expect(channelRouteSchema.parse({ channelId })).toEqual({ channelId, conditions: [], match: 'all', template: null })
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

  it('webhook: carries verdict and insight, and null for both when there are none', () => {
    const plain = formatWebhook([alert()]).items[0] as Record<string, unknown>
    expect(plain).toHaveProperty('verdict', null)
    expect(plain).toHaveProperty('insight', null)
    const verdict = { value: 'not_relevant' as const, rule: 'local_only', reason: 'Needs a local shell.', facts: ['untrusted_shell_access'] }
    const withBoth = formatWebhook([alert({ verdict, insight: insightOf('A local flaw.'), template: '{{verdict}}: {{insight.summary}}' })]).items[0] as Record<string, unknown>
    expect(withBoth.verdict).toEqual(verdict)
    expect(withBoth.insight).toMatchObject({ summary: 'A local flaw.', aiGenerated: true, model: 'claude-test' })
    expect(withBoth.text).toBe('not relevant: A local flaw.')
    expect(withBoth).not.toHaveProperty('template')
  })

  it('shows a short relevance line when the watch has a verdict, and none when it has not', () => {
    const verdict = { value: 'unsure' as const, rule: 'no_rule', reason: 'Nothing in your profile rules it out.', facts: [] }
    expect(JSON.stringify(formatSlack([alert({ verdict })]))).toContain('Relevance')
    expect(JSON.stringify(formatSlack([alert({ verdict })]))).toContain('Unsure: Nothing in your profile rules it out.')
    expect(JSON.stringify(formatSlack([alert()]))).not.toContain('Relevance')
    expect(formatTelegram([alert({ verdict })])).toContain('Relevance')
    expect(formatTelegram([alert()])).not.toContain('Relevance')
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

describe('event placeholders and sections', () => {
  const text = '{{event}} {{published}}{{#new}} fresh{{/new}}{{#updated}} changed{{/updated}}'

  it('reads the event and the publish date', () => {
    expect(renderTemplate(text, templateSamples.cve)).toBe('new 2026-12-16 fresh')
    expect(renderTemplate(text, { ...templateSamples.cve, event: 'updated' })).toBe('updated 2026-12-16 changed')
    expect(renderTemplate(text, templateSamples.kev)).toBe('exploited 2026-12-02')
    expect(renderTemplate('{{published}}', { ...templateSamples.cve, publishedAt: null })).toBe('n/a')
  })

  it('accepts them at save time', () => {
    expect(templateProblems(text)).toEqual([])
  })
})
