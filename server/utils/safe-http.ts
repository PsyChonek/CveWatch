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
// IPv6 is an allowlist: only global unicast (2000::/3) passes. That alone refuses
// loopback, ULA, link-local, multicast and every form that embeds an IPv4 address
// outside it (::ffff:0:0/96 mapped, ::/96 compatible, 64:ff9b::/96 and 64:ff9b:1::/48
// NAT64). Inside 2000::/3, Teredo and 6to4 tunnel to an embedded IPv4 address and
// the documentation range is never routable, so those are refused too.
// Separate lists per family: a BlockList holding IPv6 rules can match plain IPv4 checks.
const globalUnicast = new BlockList()
globalUnicast.addSubnet('2000::', 3, 'ipv6')
const blockedInsideGlobal = new BlockList()
for (const [net, prefix] of [['2001::', 32], ['2001:db8::', 32], ['2002::', 16]] as const) {
  blockedInsideGlobal.addSubnet(net, prefix, 'ipv6')
}

export function isBlockedAddress(address: string): boolean {
  const family = isIP(address)
  if (family === 4) return blocked.check(address, 'ipv4')
  if (family === 6) return !globalUnicast.check(address, 'ipv6') || blockedInsideGlobal.check(address, 'ipv6')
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

const maxResponseBytes = 16384

// POST JSON with an overall deadline, no redirects and a capped response body.
// The deadline covers DNS, connect, upload and download together: a socket idle
// timeout alone would let a server that drips one byte at a time hold the request open.
export function safePostJson(rawUrl: string, payload: unknown, headers: Record<string, string> = {}, timeoutMs = 10000): Promise<SafeResponse> {
  const url = assertPublicHttpsUrl(rawUrl)
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload)
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(deadline)
      fn()
    }
    const req = request(url, {
      method: 'POST',
      lookup: guardedLookup,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body).toString(),
        'user-agent': 'CveWatch/1.0 (+https://cve.vazac.dev)',
        ...headers,
      },
    }, (res) => {
      const chunks: Buffer[] = []
      let size = 0
      const done = () => finish(() => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      res.on('data', (chunk: Buffer) => {
        if (settled) return
        const room = maxResponseBytes - size
        chunks.push(room < chunk.length ? chunk.subarray(0, room) : chunk)
        size += chunk.length
        // The status is all we act on; stop reading an oversized body instead of draining it.
        if (size >= maxResponseBytes) {
          done()
          res.destroy()
        }
      })
      res.on('end', done)
      res.on('error', err => finish(() => reject(err)))
    })
    const deadline = setTimeout(() => {
      const err = new Error(`Timed out after ${timeoutMs} ms`)
      finish(() => reject(err))
      req.destroy(err)
    }, timeoutMs)
    req.on('error', err => finish(() => reject(err)))
    req.end(body)
  })
}
