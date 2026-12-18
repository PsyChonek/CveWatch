import { describe, expect, it } from 'vitest'
import { cveEvent, newCveHours, storedEvent } from '../../shared/alert-event'
import { formatSlack, formatTelegram, formatWebhook, groupAlertItems } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'

const hour = 3600 * 1000

function cve(over: Partial<AlertItem> = {}): AlertItem {
  return {
    kind: 'cve',
    event: 'updated',
    id: 'CVE-2026-142748',
    title: '.NET Framework Remote Code Execution Vulnerability',
    url: 'https://cve.vazac.dev/cve/CVE-2026-142748',
    summary: 'Code injection in .NET Framework.',
    severity: 'CRITICAL',
    score: 9.8,
    epss: 0.99,
    kevAddedAt: '2026-12-09',
    kevDueDate: '2026-12-12',
    ransomware: true,
    products: ['Microsoft .NET Framework 4.8'],
    cveIds: [],
    watchName: 'Jobka BO',
    matchedBy: 'product microsoft / .net framework',
    publishedAt: '2026-12-08T17:59:34.908Z',
    template: null,
    ...over,
  }
}

const slackText = (items: AlertItem[]) => formatSlack(items).blocks.map(b => JSON.stringify(b)).join('\n')

describe('alert events', () => {
  it('reads a CVE as new for its first two days and as updated after', () => {
    const now = Date.UTC(2026, 11, 18)
    expect(cveEvent(new Date(now - 3 * hour), now)).toBe('new')
    expect(cveEvent(new Date(now - (newCveHours + 1) * hour), now)).toBe('updated')
    expect(cveEvent(null, now)).toBe('new')
  })

  it('reads alerts from before the event was stored as their kind did', () => {
    expect(storedEvent(null, 'cve')).toBe('new')
    expect(storedEvent(null, 'kev')).toBe('kev')
    expect(storedEvent(null, 'release')).toBe('release')
    expect(storedEvent('epss', 'cve')).toBe('epss')
    expect(storedEvent('bogus', 'cve')).toBe('new')
  })

  it('starts the headline with the event and dates anything that is not new', () => {
    expect(slackText([cve()])).toContain('Updated CVE: CVE-2026-142748')
    expect(slackText([cve()])).toContain('Published: 2026-12-08')
    expect(slackText([cve({ event: 'epss' })])).toContain('EPSS rise: CVE-2026-142748')
    expect(slackText([cve({ kind: 'kev', event: 'kev' })])).toContain('Actively exploited (CISA KEV): CVE-2026-142748')
    const fresh = slackText([cve({ event: 'new' })])
    expect(fresh).toContain('New CVE: CVE-2026-142748')
    expect(fresh).not.toContain('Published')
  })

  it('sends the event to webhooks', () => {
    expect(formatWebhook([cve()]).items[0]).toMatchObject({ event: 'updated' })
  })
})

describe('groupAlertItems', () => {
  const three = () => [
    { item: cve({ watchName: 'Jobka core', matchedBy: 'product microsoft / .net' }), ref: 'd1' },
    { item: cve({ watchName: 'Jobka BO' }), ref: 'd2' },
    { item: cve({ watchName: 'Jobka ADM' }), ref: 'd3' },
  ]

  it('makes one message of one CVE that several watches alerted', () => {
    const groups = groupAlertItems(three(), null)
    expect(groups).toHaveLength(1)
    expect(groups[0]!.refs).toEqual(['d1', 'd2', 'd3'])
    const text = slackText([groups[0]!.item])
    expect(text.match(/Updated CVE/g)).toHaveLength(1)
    expect(text).toContain('Watches: Jobka core (product microsoft / .net); Jobka BO (product microsoft / .net framework); Jobka ADM')
    expect(text).not.toContain('Watch: ')
  })

  it('keeps other CVEs and other events of the same CVE apart, in order', () => {
    const groups = groupAlertItems([
      { item: cve(), ref: 1 },
      { item: cve({ id: 'CVE-2026-1' }), ref: 2 },
      { item: cve({ kind: 'kev', event: 'kev' }), ref: 3 },
      { item: cve({ watchName: 'Other' }), ref: 4 },
    ], null)
    expect(groups.map(g => g.refs)).toEqual([[1, 4], [2], [3]])
  })

  it('uses a template only when every watch has the same one, else the channel default', () => {
    const same = three().map(e => ({ ...e, item: { ...e.item, template: '{{watch}}' } }))
    expect(groupAlertItems(same, 'default')[0]!.item.template).toBe('{{watch}}')
    const mixed = three().map((e, i) => ({ ...e, item: { ...e.item, template: `:${i}: {{watch}}` } }))
    expect(groupAlertItems(mixed, 'default')[0]!.item.template).toBe('default')
    expect(groupAlertItems(mixed, null)[0]!.item.template).toBeNull()
  })

  it('lists every watch in {{watch}} and {{matchedBy}}', () => {
    const item = groupAlertItems(three().map(e => ({ ...e, item: { ...e.item, template: '{{watch}} | {{matchedBy}}' } })), null)[0]!.item
    const text = formatTelegram([item])
    expect(text).toContain('Jobka core, Jobka BO, Jobka ADM | Jobka core: product microsoft / .net; Jobka BO: product microsoft / .net framework')
  })

  it('carries the strongest verdict and names each one when the watches disagree', () => {
    const reason = 'Known to be exploited.'
    const entries = three().map((e, i) => ({ ...e, item: { ...e.item, verdict: { value: i === 1 ? 'relevant' as const : 'not_relevant' as const, rule: 'r', reason, facts: [] } } }))
    const item = groupAlertItems(entries, null)[0]!.item
    expect(item.verdict?.value).toBe('relevant')
    const text = slackText([item])
    expect(text).not.toContain('Relevance:')
    expect(text).toContain('Jobka BO (product microsoft / .net framework, relevant)')
    expect(text).toContain('Jobka core (product microsoft / .net, not relevant)')
  })

  it('shows one relevance line when the watches agree', () => {
    const entries = three().map(e => ({ ...e, item: { ...e.item, verdict: { value: 'relevant' as const, rule: 'always_deliver_kev', reason: 'In KEV.', facts: [] } } }))
    const text = slackText([groupAlertItems(entries, null)[0]!.item])
    expect(text).toContain('Relevance: Relevant: In KEV.')
    expect(text).not.toContain(', relevant)')
  })
})
