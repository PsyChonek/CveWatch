import { lookup as dnsLookup } from 'node:dns'
import { request } from 'node:https'
import { BlockList, isIP } from 'node:net'
import type { LookupFunction } from 'node:net'

// Outbound requests to user-supplied URLs (webhooks) must never reach the
// host itself, the private network, or cloud metadata endpoints.
const blocked = new BlockList()
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) blocked.addSubnet(net, prefix, 'ipv4')
// IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) ranges are not listed:
// BlockList applies them to every plain IPv4 address. Mapped addresses are
// unwrapped and checked against the IPv4 rules instead.
for (const [net, prefix] of [
  ['::', 128], ['::1', 128], ['100::', 64], ['2001:db8::', 32],
  ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
] as const) blocked.addSubnet(net, prefix, 'ipv6')

const mappedIpv4 = /^(?:::ffff:|64:ff9b::)(\d{1,3}(?:\.\d{1,3}){3})$/i

export function isBlockedAddress(address: string): boolean {
  const family = isIP(address)
  if (family === 4) return blocked.check(address, 'ipv4')
  if (family === 6) {
    const mapped = address.match(mappedIpv4)?.[1]
    if (mapped) return blocked.check(mapped, 'ipv4')
    // Hex-form mapped addresses (::ffff:7f00:1) are rare in DNS answers; refuse them.
    if (/^(?:::ffff:|64:ff9b::)/i.test(address)) return true
    return blocked.check(address, 'ipv6')
  }
  return true
}

const guardedLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, '', 0)
    const list = addresses as { address: string, family: number }[]
    const bad = list.find(a => isBlockedAddress(a.address))
    if (bad || list.length === 0) {
      return callback(new Error(`Refusing to connect to ${hostname}: non-public address`), '', 0)
    }
    const first = list[0]!
    if ((options as { all?: boolean }).all) {
      (callback as unknown as (e: null, a: typeof list) => void)(null, list)
    }
    else {
      callback(null, first.address, first.family)
    }
  })
}

export interface SafeResponse {
  status: number
  body: string
}

export function assertPublicHttpsUrl(raw: string): URL {
  let url: URL
  try {
    url = new URL(raw)
  }
  catch {
    throw new Error('Invalid URL')
  }
  if (url.protocol !== 'https:') throw new Error('URL must use https')
  if (url.username || url.password) throw new Error('URL must not contain credentials')
  if (isIP(url.hostname.replace(/^\[|\]$/g, ''))) throw new Error('URL must use a host name, not an IP address')
  if (url.port && url.port !== '443') throw new Error('URL must use port 443')
  return url
}

// POST JSON with a hard timeout, no redirects and a capped response body.
export function safePostJson(rawUrl: string, payload: unknown, headers: Record<string, string> = {}, timeoutMs = 10000): Promise<SafeResponse> {
  const url = assertPublicHttpsUrl(rawUrl)
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload)
  return new Promise((resolve, reject) => {
    const req = request(url, {
      method: 'POST',
      lookup: guardedLookup,
      timeout: timeoutMs,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body).toString(),
        'user-agent': 'CveWatch/1.0 (+https://cve.vazac.dev)',
        ...headers,
      },
    }, (res) => {
      const chunks: Buffer[] = []
      let size = 0
      res.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size <= 16384) chunks.push(chunk)
      })
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      res.on('error', reject)
    })
    req.on('timeout', () => req.destroy(new Error(`Timed out after ${timeoutMs} ms`)))
    req.on('error', reject)
    req.end(body)
  })
}
