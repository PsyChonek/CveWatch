import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { formatDiscord, formatSlack, formatTelegram, validateChannelUrl, webhookHeaders } from '../../server/utils/channels'
import type { AlertItem } from '../../server/utils/channels'
import { decryptJson, encryptJson, hmacSha256 } from '../../server/utils/crypto'
import { assertPublicHttpsUrl, isBlockedAddress } from '../../server/utils/safe-http'

describe('isBlockedAddress', () => {
  it('blocks loopback, private, link-local and metadata ranges', () => {
    for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.100.1.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1']) {
      expect(isBlockedAddress(ip), ip).toBe(true)
    }
  })
  it('blocks IPv6 forms that embed or tunnel an IPv4 address, and non-global ranges', () => {
    for (const ip of ['::ffff:7f00:1', '::7f00:1', '::127.0.0.1', '64:ff9b::7f00:1', '64:ff9b:1::1', '2002:7f00:1::1', '2001:0:4136:e378::1', '2001:db8::1', 'ff02::1']) {
      expect(isBlockedAddress(ip), ip).toBe(true)
    }
  })
  it('allows public addresses', () => {
    for (const ip of ['1.1.1.1', '140.82.112.3', '2606:4700:4700::1111', '2a00:1450:4001:80e::200e']) {
      expect(isBlockedAddress(ip), ip).toBe(false)
    }
  })
})

describe('assertPublicHttpsUrl', () => {
  it('rejects non-https, credentials, raw IPs and odd ports', () => {
    expect(() => assertPublicHttpsUrl('http://example.com/hook')).toThrow()
    expect(() => assertPublicHttpsUrl('https://user:pw@example.com/hook')).toThrow()
    expect(() => assertPublicHttpsUrl('https://127.0.0.1/hook')).toThrow()
    expect(() => assertPublicHttpsUrl('https://[::1]/hook')).toThrow()
    expect(() => assertPublicHttpsUrl('https://example.com:8443/hook')).toThrow()
    expect(assertPublicHttpsUrl('https://example.com/hook').hostname).toBe('example.com')
  })
})

describe('validateChannelUrl', () => {
  it('only accepts the provider host for typed channels', () => {
    expect(() => validateChannelUrl('slack', 'https://hooks.slack.com/services/T0/B0/x')).not.toThrow()
    expect(() => validateChannelUrl('slack', 'https://evil.example/services/T0/B0/x')).toThrow()
    expect(() => validateChannelUrl('discord', 'https://discord.com/api/webhooks/123/abc-DEF')).not.toThrow()
    expect(() => validateChannelUrl('discord', 'https://discord.com.evil.example/api/webhooks/1/a')).toThrow()
    expect(() => validateChannelUrl('teams', 'https://prod-01.westeurope.logic.azure.com/workflows/abc')).not.toThrow()
    expect(() => validateChannelUrl('teams', 'https://logic.azure.com.evil.example/workflows')).toThrow()
  })
})

describe('encryptJson', () => {
  it('round-trips and detects tampering', () => {
    const key = randomBytes(32)
    const sealed = encryptJson({ url: 'https://hooks.slack.com/services/x' }, key)
    expect(sealed).not.toContain('hooks.slack.com')
    expect(decryptJson(sealed, key)).toEqual({ url: 'https://hooks.slack.com/services/x' })
    const parts = sealed.split('.')
    parts[3] = Buffer.from('tampered').toString('base64url')
    expect(() => decryptJson(parts.join('.'), key)).toThrow()
    expect(() => decryptJson(sealed, randomBytes(32))).toThrow()
  })
  it('signs webhook bodies with HMAC-SHA256', () => {
    expect(hmacSha256('secret', 'body')).toBe('dc46983557fea127b43af721467eb9b3fde2338fe3e14f51952aa8478c13d355')
  })
})

describe('webhookHeaders', () => {
  // Verifies the way docs/webhooks.md tells receivers to, independent of the sender code.
  const receiverAccepts = (secret: string, body: string, headers: Record<string, string>, nowSeconds: number) => {
    const timestamp = Number(headers['x-cvewatch-timestamp'])
    if (!Number.isInteger(timestamp) || Math.abs(nowSeconds - timestamp) > 300) return false
    const expected = `sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`
    const given = headers['x-cvewatch-signature'] ?? ''
    return given.length === expected.length && timingSafeEqual(Buffer.from(given), Buffer.from(expected))
  }
  const secret = 'whsec-test'
  const body = '{"event":"alert"}'
  const sentAt = new Date('2026-12-16T12:00:00Z')
  const now = sentAt.getTime() / 1000

  it('signs the timestamp together with the body', () => {
    const headers = webhookHeaders(secret, body, sentAt)
    expect(headers['x-cvewatch-timestamp']).toBe(String(now))
    expect(receiverAccepts(secret, body, headers, now + 10)).toBe(true)
  })
  it('lets a receiver refuse replays, edits and foreign secrets', () => {
    const headers = webhookHeaders(secret, body, sentAt)
    // A captured delivery replayed later is too old...
    expect(receiverAccepts(secret, body, headers, now + 301)).toBe(false)
    // ...and moving its timestamp forward breaks the signature.
    expect(receiverAccepts(secret, body, { ...headers, 'x-cvewatch-timestamp': String(now + 300) }, now + 301)).toBe(false)
    expect(receiverAccepts(secret, '{"event":"digest"}', headers, now)).toBe(false)
    expect(receiverAccepts('other-secret', body, headers, now)).toBe(false)
  })
  it('sends no signature headers without a secret', () => {
    expect(webhookHeaders(undefined, body, sentAt)).toEqual({})
  })
})

describe('formatters', () => {
  const item: AlertItem = {
    kind: 'kev', id: 'CVE-2026-142748', title: '<script>x</script> .NET RCE', url: 'https://cve.vazac.dev/cve/CVE-2026-142748',
    summary: 's', severity: 'CRITICAL', score: 9.8, epss: 0.9999, kevAddedAt: '2026-12-09', kevDueDate: '2026-12-12', ransomware: true,
    products: ['Microsoft .NET Framework 4.8'], cveIds: [], watchName: 'Prod', matchedBy: 'product .net framework', publishedAt: '2026-12-08T17:59:34Z',
  }
  it('escapes markup per channel and keeps the essentials', () => {
    expect(formatTelegram([item])).toContain('&lt;script&gt;')
    expect(formatTelegram([item])).toContain('CISA KEV')
    expect(JSON.stringify(formatSlack([item]))).toContain('&lt;script&gt;')
    const discord = formatDiscord([item])
    expect(discord.allowed_mentions).toEqual({ parse: [] })
    expect(discord.embeds[0]!.color).toBe(0xB3261E)
  })
})
