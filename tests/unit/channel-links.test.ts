import { describe, expect, it } from 'vitest'
import { formatDiscord, formatSlack, formatTeams, formatTelegram } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'

// Upstream text ends up inside link markup. A release tag can hold `]`, `(` and `)`, so a
// hostile tag must not be able to close the link early and point it somewhere else.

function release(over: Partial<AlertItem> = {}): AlertItem {
  return {
    kind: 'release',
    event: 'release',
    id: 'owner/repo v1](https://evil.example)',
    title: 'v1](https://evil.example)',
    url: 'https://github.com/owner/repo/releases/tag/v1',
    summary: 'notes',
    severity: null,
    score: null,
    epss: null,
    kevAddedAt: null,
    kevDueDate: null,
    ransomware: null,
    products: [],
    cveIds: [],
    watchName: 'Prod',
    matchedBy: 'repo owner/repo',
    publishedAt: null,
    template: null,
    ...over,
  }
}

const teamsBlocks = (item: AlertItem) => formatTeams([item]).attachments[0]!.content.body as { type: string, text?: string, facts?: { title: string, value: string }[] }[]

describe('Teams link markup', () => {
  it('escapes the headline so a tag cannot close the link', () => {
    const text = teamsBlocks(release())[0]!.text!
    expect(text).toContain('v1\\](https://evil.example)')
    // Exactly one live "](": the one that starts the real target.
    expect(text.match(/(?<!\\)\]\(/g)).toHaveLength(1)
    expect(text.endsWith('](https://github.com/owner/repo/releases/tag/v1)')).toBe(true)
  })

  it('percent-encodes brackets and parentheses in the link target instead of dropping the link', () => {
    const text = teamsBlocks(release({ id: 'owner/repo v1', url: 'https://example.com/a(b)c[d]' }))[0]!.text!
    expect(text.endsWith('](https://example.com/a%28b%29c%5Bd%5D)')).toBe(true)
  })

  it('escapes the title and the fact values it shows', () => {
    const blocks = teamsBlocks(release({ products: ['x](https://evil.example)'] }))
    expect(blocks[1]!.text).toBe('v1\\](https://evil.example)')
    const values = blocks.find(b => b.type === 'FactSet')!.facts!.map(f => f.value).join('\n')
    expect(values).not.toMatch(/(?<!\\)\]\(/)
  })
})

describe('other channels', () => {
  const hostile = release({ url: 'https://example.com/a(b)c', products: ['x](https://evil.example)'] })

  it('Discord: the description and fields cannot hold a live link, the embed url stays valid', () => {
    const [embed] = formatDiscord([hostile]).embeds
    expect(embed!.description).toBe('v1\\](https://evil.example)')
    expect(embed!.fields!.map(f => f.value).join('\n')).not.toMatch(/(?<!\\)\]\(/)
    expect(embed!.url).toBe('https://example.com/a%28b%29c')
  })

  it('Slack: no markdown link syntax exists, and the target is encoded and cannot close the link', () => {
    const [section] = (formatSlack([hostile]).blocks as { text?: { text: string } }[]).map(b => b.text!.text)
    expect(section).toContain('<https://example.com/a%28b%29c|')
    expect(section!.match(/<[^>]*>/g)).toHaveLength(1)
  })

  it('Telegram: the href holds the encoded target', () => {
    expect(formatTelegram([hostile])).toContain('<a href="https://example.com/a%28b%29c">')
  })
})
