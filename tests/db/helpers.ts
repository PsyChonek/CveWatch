import { expect } from 'vitest'

// Helpers for the tests that talk to a live dev server (CVEWATCH_TEST_URL). tests/db/authz.test.ts
// keeps its own copies; new files use these.
export const base = process.env.CVEWATCH_TEST_URL

// The server rate-limits per client address (nuxt-security: 20 sign-ins and 20 token
// requests per 5 minutes, 300 other requests). A real user is behind the proxy with an
// address of their own, so every test user gets one too, and the suite's total request
// count never meets a per-address limit.
const clientAddress = new Map<string, string>()
export function addressOf(key: string | null): Record<string, string> {
  key ??= 'anonymous'
  if (!clientAddress.has(key)) clientAddress.set(key, `198.51.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 254) + 1}`)
  return { 'x-forwarded-for': clientAddress.get(key)! }
}

export async function login(name: string): Promise<string> {
  const res = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual', headers: addressOf(`login-${name}`) })
  const cookie = res.headers.getSetCookie().find(c => c.startsWith('cvewatch-session='))
  if (!cookie) throw new Error(`dev login failed for ${name}: ${res.status}`)
  return cookie.split(';')[0]!
}

// The web app's own API: a session cookie and a matching Origin.
export function api(cookie: string | null, path: string, init: RequestInit = {}) {
  return fetch(`${base}${path}`, {
    ...init,
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      'origin': base!,
      ...(cookie ? { cookie } : {}),
      ...addressOf(cookie),
      ...(init.headers as Record<string, string> | undefined),
    },
  })
}

// The token API: a bearer token, no cookie, no Origin.
export function v1(token: string | null, path: string, init: RequestInit = {}) {
  return fetch(`${base}${path}`, {
    ...init,
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...addressOf(token),
      ...(init.headers as Record<string, string> | undefined),
    },
  })
}

export async function newToken(cookie: string, body: { name: string, scopes: string[], expiresInDays?: number | null }) {
  const res = await api(cookie, '/api/tokens', { method: 'POST', body: JSON.stringify(body) })
  expect(res.status).toBe(201)
  return await res.json() as { id: string, token: string, prefix: string, scopes: string[], expiresAt: string | null }
}

export const filters = { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true, networkOnly: false, noPrivileges: false, noUserInteraction: false }

export const watchBody = (extra: Record<string, unknown> = {}) => JSON.stringify({
  name: 'mcp test',
  enabled: false,
  rules: [{ type: 'keyword', value: 'keycloak' }],
  filters,
  mode: 'instant',
  digestHour: 7,
  channelIds: [],
  routes: [],
  ...extra,
})

export async function slackChannel(cookie: string, name: string, tail: string): Promise<string> {
  const res = await api(cookie, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name, url: `https://hooks.slack.com/services/T000/B000/${tail}` }) })
  expect(res.status).toBe(201)
  return (await res.json()).id as string
}

// One JSON-RPC request to /mcp with a bearer token (or none).
let rpcId = 0
export function rpc(token: string | null, method: string, params?: unknown, headers: Record<string, string> = {}) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      'accept': 'application/json, text/event-stream',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...addressOf(token),
      ...headers,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
  })
}

export interface ToolOutcome {
  isError: boolean
  text: string
  // The tool's JSON result; undefined for an error, which is plain text. Loosely typed on
  // purpose: the tests read it field by field and the shape is what they check.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json?: any
}

export async function callTool(token: string, name: string, args: Record<string, unknown> = {}): Promise<ToolOutcome> {
  const res = await rpc(token, 'tools/call', { name, arguments: args })
  expect(res.status, `${name} http status`).toBe(200)
  const body = await res.json() as { result: { isError?: boolean, content: { text: string }[] } }
  const text = body.result.content[0]!.text
  const isError = body.result.isError === true
  return { isError, text, json: isError ? undefined : JSON.parse(text) }
}
