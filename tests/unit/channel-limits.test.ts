import { describe, expect, it } from 'vitest'
import { formatDiscord, formatSlack, formatTeams, formatTelegram, groupAlertItems } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'
import { maxTemplateLength } from '../../shared/template'

// Slack, Discord, Teams and Telegram answer 400 to an oversized message, and repeated
// failures disable the channel. Upstream text is attacker-influenced, so the worst case
// has to stay inside every limit, for one alert and for a full digest.

const huge = (char: string, n: number) => char.repeat(n)

function worst(over: Partial<AlertItem> = {}): AlertItem {
  return {
    kind: 'kev',
    event: 'kev',
    id: `CVE-2026-${huge('9', 400)}`,
    title: huge('&', 300),
    url: `https://cve.vazac.dev/cve/${huge('a', 3000)}`,
    summary: huge('<', 20000),
    severity: 'CRITICAL',
    score: 9.8,
    epss: 0.99,
    kevAddedAt: '2026-12-16',
    kevDueDate: '2027-01-06',
    ransomware: true,
    products: Array.from({ length: 6 }, () => huge('&', 600)),
    cveIds: Array.from({ length: 10 }, () => huge('<', 300)),
    watchName: huge('&', 80),
    matchedBy: huge('&', 214),
    publishedAt: '2026-12-16T10:30:00.000Z',
    template: null,
    ...over,
  }
}

const quotes = () => worst({ title: huge('"', 300), products: Array.from({ length: 4 }, () => huge('"', 500)) })
const longTemplate = () => worst({ template: '{{title}}{{description}}{{products}}'.repeat(40).slice(0, maxTemplateLength) })
const release = () => worst({ kind: 'release', id: `${huge('a', 200)}/${huge('b', 200)} ${huge('v', 300)}`, url: `https://github.com/${huge('x', 400)}` })
// The reason and the summary are model output about third-party text: worst case both
// are long and full of markup, in the facts and in a template.
const verdictHeavy = () => worst({
  verdict: { value: 'not_relevant', rule: 'local_only', reason: huge('<&', 1500), facts: ['untrusted_shell_access'] },
  insight: {
    summary: huge('&', 600),
    attackPath: 'local',
    flags: { localOnly: true, requiresAuth: null, requiresAdmin: null, requiresUserInteraction: null, requiresNonDefaultConfig: null, requiresFeature: [], component: '' },
    conflict: false,
    model: 'claude-test',
    aiGenerated: true,
  },
})
const verdictTemplate = () => ({ ...verdictHeavy(), template: '{{verdict}} {{verdict.reason}} {{insight.summary}} '.repeat(30).slice(0, maxTemplateLength) })
// Twenty watches with the longest names, each judging the CVE differently, in one message.
const grouped = () => groupAlertItems(Array.from({ length: 20 }, (_, i) => ({
  item: worst({
    watchName: huge('&', 80),
    matchedBy: huge('<', 500),
    verdict: { value: i % 2 ? 'relevant' : 'not_relevant', rule: 'local_only', reason: huge('<&', 300), facts: [] },
    template: i % 2 ? null : '{{watch}} {{matchedBy}}',
  }),
  ref: i,
})), null)[0]!.item
const cases: [string, () => AlertItem][] = [['entity heavy', () => worst()], ['quotes', quotes], ['max length template', longTemplate], ['release with long names', release], ['verdict and insight', verdictHeavy], ['verdict and insight in a template', verdictTemplate], ['grouped watches', grouped]]
const intro = `Daily digest for "${huge('&', 80)}": 10 alerts`

describe('Telegram', () => {
  it.each(cases)('keeps one %s alert under 4096 characters with its tags whole', (_name, make) => {
    const text = formatTelegram([make()])
    expect(text.length).toBeLessThanOrEqual(4096)
    expect(text).toMatch(/^<b>/)
    expect((text.match(/<b>/g) ?? []).length).toBe((text.match(/<\/b>/g) ?? []).length)
    expect((text.match(/<a /g) ?? []).length).toBe((text.match(/<\/a>/g) ?? []).length)
    expect(text).not.toMatch(/&(?!(amp|lt|gt);)/)
  })

  it.each(cases)('keeps a digest of ten %s alerts under 4096 characters', (_name, make) => {
    const text = formatTelegram(Array.from({ length: 10 }, make), intro)
    expect(text.length).toBeLessThanOrEqual(4096)
    // Either every alert is there (as a headline when too big for more) or the rest is counted.
    const shown = (text.match(/<b>(New release|Actively exploited|New CVE|Updated CVE|EPSS rise)/g) ?? []).length
    expect(shown === 10 || /and \d+ more$/.test(text)).toBe(true)
    expect(text).not.toMatch(/&(?!(amp|lt|gt);)/)
    expect((text.match(/<b>/g) ?? []).length).toBe((text.match(/<\/b>/g) ?? []).length)
  })

  it('falls back to the headline when one alert cannot fit and drops the link when it is not safe', () => {
    const text = formatTelegram([worst()])
    expect(text).toContain('Actively exploited')
    expect(text).not.toContain('Watch:')
    expect(text).not.toContain('<a ')
  })

  it('keeps the full text for an ordinary alert', () => {
    const text = formatTelegram([worst({ title: 'Plain', id: 'CVE-2026-1', url: 'https://cve.vazac.dev/cve/CVE-2026-1', products: ['Acme'], cveIds: [], watchName: 'Prod', matchedBy: 'acme', summary: 'x' })])
    expect(text).toContain('<a href="https://cve.vazac.dev/cve/CVE-2026-1">')
    expect(text).toContain('Watch: Prod (acme)')
  })

  it('does not let a quote in a link end the href', () => {
    expect(formatTelegram([worst({ url: 'https://example.com/a"onmouseover="x', id: 'CVE-1' })])).not.toContain('href=')
  })
})

describe('Slack', () => {
  const sections = (payload: ReturnType<typeof formatSlack>) => (payload.blocks as { type: string, text?: { text: string } }[]).filter(b => b.type === 'section').map(b => b.text!.text)

  it.each(cases)('keeps every section of %s alerts under 3000 characters', (_name, make) => {
    const payload = formatSlack(Array.from({ length: 20 }, make), intro)
    expect(payload.blocks.length).toBeLessThanOrEqual(50)
    for (const text of sections(payload)) {
      expect(text.length).toBeLessThanOrEqual(3000)
      expect(text).not.toMatch(/&(?!(amp|lt|gt);)/)
    }
    expect(payload.text.length).toBeLessThanOrEqual(40000)
  })

  it('keeps the template text next to the longest headline', () => {
    const [section] = sections(formatSlack([longTemplate()]))
    expect(section!.split('\n').length).toBe(2)
    expect(section!.length).toBeLessThanOrEqual(3000)
  })

  it('does not let upstream text in the fallback line mention anyone', () => {
    const payload = formatSlack([worst({ kind: 'release', id: '<!channel> v1', url: 'https://example.com/x' })])
    expect(payload.text).not.toContain('<!channel>')
    expect(payload.text).toContain('&lt;!channel&gt;')
  })

  it('does not let a link target close the link', () => {
    const [section] = sections(formatSlack([worst({ url: 'https://example.com/a>b|c', id: 'CVE-1' })]))
    expect(section).not.toContain('example.com')
  })
})

describe('Discord', () => {
  it.each(cases)('keeps the embeds of %s alerts inside the message limits', (_name, make) => {
    const payload = formatDiscord(Array.from({ length: 10 }, make), intro)
    expect(payload.embeds.length).toBeGreaterThan(0)
    expect(payload.embeds.length).toBeLessThanOrEqual(10)
    let total = 0
    for (const embed of payload.embeds) {
      expect(embed.title.length).toBeLessThanOrEqual(256)
      expect(embed.description.length).toBeLessThanOrEqual(4096)
      for (const field of embed.fields ?? []) expect(field.value.length).toBeLessThanOrEqual(1024)
      expect((embed.fields ?? []).length).toBeLessThanOrEqual(25)
      total += embed.title.length + embed.description.length + (embed.fields ?? []).reduce((n, f) => n + f.name.length + f.value.length, 0)
      if (embed.url) expect(embed.url.length).toBeLessThanOrEqual(2048)
    }
    expect(total).toBeLessThanOrEqual(6000)
    expect(payload.content!.length).toBeLessThanOrEqual(2000)
  })

  it('says how many alerts did not fit', () => {
    const payload = formatDiscord(Array.from({ length: 10 }, () => worst()), intro)
    expect(payload.embeds.length).toBeLessThan(10)
    expect(payload.content).toContain(`and ${10 - payload.embeds.length} more`)
  })

  it('sends no embed url instead of an invalid one', () => {
    expect(formatDiscord([worst({ url: 'not a url' })]).embeds[0]!.url).toBeUndefined()
  })
})

describe('Teams', () => {
  it.each(cases)('keeps a card of %s alerts under 28 KB', (_name, make) => {
    const card = formatTeams(Array.from({ length: 15 }, make), intro)
    expect(JSON.stringify(card).length).toBeLessThanOrEqual(28000)
    const body = card.attachments[0]!.content.body as { text?: string }[]
    expect(body.length).toBeGreaterThan(2)
  })

  it('says how many alerts did not fit', () => {
    const card = formatTeams(Array.from({ length: 15 }, () => worst()), intro)
    const body = card.attachments[0]!.content.body as { text?: string }[]
    expect(body.at(-1)!.text).toMatch(/^and \d+ more$/)
  })
})
