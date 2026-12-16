import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { api, base, callTool, login, newToken, rpc, slackChannel, v1, watchBody } from './helpers'

// The MCP endpoint over HTTP, as an agent talks to it. Needs a live server with
// NUXT_PUBLIC_DEV_LOGIN=true, like tests/db/authz.test.ts:
//   CVEWATCH_TEST_URL=http://localhost:3000 pnpm test:db
const run = base ? describe : describe.skip

const rules = [{ type: 'keyword', value: 'keycloak' }]

async function usage(token: string) {
  return (await callTool(token, 'get_usage')).json as { usage: Record<string, number>, limits: Record<string, number> }
}

run('MCP at /mcp', () => {
  let alice: string
  let bob: string
  let aliceRead: Awaited<ReturnType<typeof newToken>>
  let aliceWrite: Awaited<ReturnType<typeof newToken>>
  let bobRead: Awaited<ReturnType<typeof newToken>>
  let bobWrite: Awaited<ReturnType<typeof newToken>>
  let aliceChannel: string
  let aliceWatchId: string

  beforeAll(async () => {
    alice = await login(`mcpalice-${Date.now()}`)
    bob = await login(`mcpbob-${Date.now()}`)
    aliceRead = await newToken(alice, { name: 'a read', scopes: ['read'] })
    aliceWrite = await newToken(alice, { name: 'a write', scopes: ['write'] })
    bobRead = await newToken(bob, { name: 'b read', scopes: ['read'] })
    bobWrite = await newToken(bob, { name: 'b write', scopes: ['write'] })
    aliceChannel = await slackChannel(alice, 'Alerts', 'mcpsecret1')
    const created = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:alice', name: 'Alice stack', rules })
    expect(created.isError, created.text).toBe(false)
    aliceWatchId = created.json.watch.id
  })

  afterAll(async () => {
    for (const cookie of [alice, bob]) if (cookie) await api(cookie, '/api/account', { method: 'DELETE' })
  })

  it('answers 401 without a bearer token, and does not take the session cookie', async () => {
    const init = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }
    const none = await rpc(null, 'initialize', init)
    expect(none.status).toBe(401)
    expect(none.headers.get('www-authenticate')).toContain('Bearer')
    // The cookie of a signed-in user is not a credential here, with or without an Origin.
    for (const headers of [{ cookie: alice }, { cookie: alice, origin: base! }]) {
      expect((await rpc(null, 'tools/list', undefined, headers)).status).toBe(401)
      expect((await rpc(null, 'tools/call', { name: 'list_watches', arguments: {} }, headers)).status).toBe(401)
    }
    for (const token of ['not-a-token', `cvw_${'a'.repeat(43)}`, aliceRead.token.slice(0, -1)]) {
      expect((await rpc(token, 'tools/list')).status, token.slice(0, 8)).toBe(401)
    }
  })

  it('refuses a request that comes from a page on another site', async () => {
    expect((await rpc(aliceRead.token, 'tools/list', undefined, { origin: 'https://evil.example' })).status).toBe(403)
    expect((await rpc(aliceRead.token, 'tools/list', undefined, { origin: base! })).status).toBe(200)
  })

  it('has no stream: GET and DELETE are 405 and everything else is POST', async () => {
    for (const method of ['GET', 'DELETE', 'PUT']) {
      const res = await fetch(`${base}/mcp`, { method, headers: { authorization: `Bearer ${aliceRead.token}` } })
      expect(res.status, method).toBe(405)
      expect(res.headers.get('allow')).toBe('POST')
    }
  })

  it('initializes as cvewatch and lists every tool with its schema', async () => {
    const init = await rpc(aliceRead.token, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } })
    expect(init.status).toBe(200)
    const info = (await init.json()).result
    expect(info.serverInfo.name).toBe('cvewatch')
    expect(info.instructions).toContain('upsert_watch')
    expect(info.protocolVersion).toBeTruthy()

    const list = await rpc(aliceRead.token, 'tools/list')
    const tools = (await list.json()).result.tools as { name: string, description: string, inputSchema: { type: string } }[]
    expect(tools.map(t => t.name).sort()).toEqual([
      'delete_watch', 'get_cve', 'get_usage', 'get_watch', 'get_watch_alerts', 'list_channels', 'list_kev', 'list_watches', 'preview_watch', 'search_cves', 'upsert_watch',
    ])
    for (const tool of tools) {
      expect(tool.description.length, tool.name).toBeGreaterThan(40)
      expect(tool.inputSchema.type).toBe('object')
    }
  })

  it('does not count the protocol messages, only tool calls, in the fair-use classes', async () => {
    const before = await usage(aliceRead.token)
    await rpc(aliceRead.token, 'tools/list')
    await rpc(aliceRead.token, 'ping')
    expect((await usage(aliceRead.token)).usage).toEqual(before.usage)

    expect((await callTool(aliceRead.token, 'search_cves', { q: 'keycloak' })).isError).toBe(false)
    expect((await callTool(aliceRead.token, 'list_watches')).isError).toBe(false)
    const after = await usage(aliceRead.token)
    expect(after.usage.reads).toBe(before.usage.reads + 2)
    expect(after.usage.writes).toBe(before.usage.writes)
  })

  it('gives a read token an error, not a change, when it calls a write tool', async () => {
    const writesBefore = (await usage(aliceRead.token)).usage.writes
    const before = await callTool(aliceRead.token, 'list_watches')
    const res = await callTool(aliceRead.token, 'upsert_watch', { key: 'stack:sneaky', name: 'Sneaky', rules })
    expect(res.isError).toBe(true)
    expect(res.text).toContain('no write access')
    const del = await callTool(aliceRead.token, 'delete_watch', { key: 'stack:alice' })
    expect(del.isError).toBe(true)
    expect(del.text).toContain('no write access')
    const after = await callTool(aliceRead.token, 'list_watches')
    expect(after.json.watches.map((w: { key: string }) => w.key).sort()).toEqual(before.json.watches.map((w: { key: string }) => w.key).sort())
    expect(after.json.watches.some((w: { key: string }) => w.key === 'stack:sneaky')).toBe(false)
    // A refused call is not counted as a write.
    expect((await usage(aliceRead.token)).usage.writes).toBe(writesBefore)
  })

  it('answers not found for another user\'s watch, by id and by key, with a write token too', async () => {
    for (const token of [bobRead.token, bobWrite.token]) {
      for (const [tool, args] of [
        ['get_watch', { id: aliceWatchId }],
        ['get_watch', { key: 'stack:alice' }],
        ['get_watch_alerts', { id: aliceWatchId }],
        ['get_watch_alerts', { key: 'stack:alice' }],
      ] as [string, Record<string, unknown>][]) {
        const res = await callTool(token, tool, args)
        expect(res.isError, `${tool} ${JSON.stringify(args)}`).toBe(true)
        expect(res.text).toContain('Not found')
        expect(res.text).not.toContain('Alice stack')
      }
    }
    const del = await callTool(bobWrite.token, 'delete_watch', { id: aliceWatchId })
    expect(del.isError).toBe(true)
    expect(del.text).toContain('Not found')
    expect((await callTool(bobWrite.token, 'get_watch', { id: 'not-a-uuid' })).text).toContain('Not found')
    const mine = await callTool(aliceRead.token, 'get_watch', { id: aliceWatchId })
    expect(mine.json).toMatchObject({ id: aliceWatchId, key: 'stack:alice', name: 'Alice stack' })
    const bobsList = await callTool(bobRead.token, 'list_watches')
    expect(JSON.stringify(bobsList.json)).not.toContain(aliceWatchId)
  })

  it('creates a watch for a new key and updates the same one for a repeated key', async () => {
    const first = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:api-prod', name: 'API prod', rules, filters: { networkOnly: true, minCvss: 7 } })
    expect(first.json.action).toBe('created')
    const id = first.json.watch.id as string

    const second = await callTool(aliceWrite.token, 'upsert_watch', {
      key: 'stack:api-prod',
      name: 'API prod v2',
      rules: [...rules, { type: 'package', ecosystem: 'npm', name: 'lodash', versions: ['4.17.20'] }],
      filters: { minCvss: 9 },
    })
    expect(second.json.action).toBe('updated')
    expect(second.json.watch.id).toBe(id)
    expect(second.json.watch.name).toBe('API prod v2')
    expect(second.json.watch.rules).toHaveLength(2)
    // What the second call left out keeps its value: only minCvss changed in the filters.
    expect(second.json.watch.filters).toMatchObject({ minCvss: 9, networkOnly: true, includeUnscored: true })

    const list = await callTool(aliceRead.token, 'list_watches')
    expect(list.json.watches.filter((w: { key?: string }) => w.key === 'stack:api-prod')).toHaveLength(1)
    // The REST API sees the same single watch.
    const rest = await (await v1(aliceRead.token, '/api/v1/watches')).json() as { id: string, key: string | null }[]
    expect(rest.filter(w => w.key === 'stack:api-prod').map(w => w.id)).toEqual([id])
  })

  it('keeps enabled, mode and channels when an update leaves them out, and changes them when given', async () => {
    const channel = await callTool(aliceWrite.token, 'upsert_watch', {
      key: 'stack:keep',
      name: 'Keep',
      rules,
      enabled: false,
      mode: 'daily',
      digestHour: 9,
      channels: [{ channelId: aliceChannel, conditions: [{ field: 'severity', op: 'gte', value: 'high' }], template: '{{id}} needs a look' }],
    })
    expect(channel.isError, channel.text).toBe(false)
    expect(channel.json.watch).toMatchObject({ enabled: false, mode: 'daily', digestHour: 9 })
    expect(channel.json.watch.channels).toEqual([{ channelId: aliceChannel, conditions: [{ field: 'severity', op: 'gte', value: 'high' }], template: '{{id}} needs a look' }])

    const renamed = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:keep', name: 'Keep renamed', rules })
    expect(renamed.json.action).toBe('updated')
    expect(renamed.json.watch).toMatchObject({ name: 'Keep renamed', enabled: false, mode: 'daily', digestHour: 9 })
    expect(renamed.json.watch.channels).toHaveLength(1)
    expect(renamed.json.watch.channels[0].template).toBe('{{id}} needs a look')

    const unlinked = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:keep', name: 'Keep renamed', rules, channels: [], enabled: true })
    expect(unlinked.json.watch.enabled).toBe(true)
    expect(unlinked.json.watch.channels).toBeUndefined()
    expect((await callTool(aliceRead.token, 'get_watch', { key: 'stack:keep' })).json.channels).toBeUndefined()
  })

  it('lets a second user use the same key without touching the first user\'s watch', async () => {
    const mine = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:shared-name', name: 'Alice shared', rules })
    const theirs = await callTool(bobWrite.token, 'upsert_watch', { key: 'stack:shared-name', name: 'Bob shared', rules: [{ type: 'keyword', value: 'nginx' }] })
    expect(mine.json.action).toBe('created')
    expect(theirs.json.action).toBe('created')
    expect(theirs.json.watch.id).not.toBe(mine.json.watch.id)

    await callTool(bobWrite.token, 'upsert_watch', { key: 'stack:shared-name', name: 'Bob shared v2', rules: [{ type: 'keyword', value: 'nginx' }] })
    expect((await callTool(aliceRead.token, 'get_watch', { key: 'stack:shared-name' })).json).toMatchObject({ id: mine.json.watch.id, name: 'Alice shared' })
    expect((await callTool(bobRead.token, 'get_watch', { key: 'stack:shared-name' })).json).toMatchObject({ id: theirs.json.watch.id, name: 'Bob shared v2' })

    expect((await callTool(bobWrite.token, 'delete_watch', { key: 'stack:shared-name' })).json).toEqual({ deleted: true, id: theirs.json.watch.id })
    expect((await callTool(bobRead.token, 'get_watch', { key: 'stack:shared-name' })).isError).toBe(true)
    expect((await callTool(aliceRead.token, 'get_watch', { key: 'stack:shared-name' })).isError).toBe(false)
  })

  it('does not create twice when runs race on a new key', async () => {
    const fred = await login(`mcpfred-${Date.now()}`)
    const token = await newToken(fred, { name: 'race', scopes: ['write'] })
    const calls = await Promise.all(Array.from({ length: 5 }, (_, i) => callTool(token.token, 'upsert_watch', { key: 'stack:race', name: `Race ${i}`, rules })))
    for (const call of calls) expect(call.isError, call.text).toBe(false)
    expect(calls.filter(c => c.json.action === 'created')).toHaveLength(1)
    const list = await callTool(token.token, 'list_watches')
    expect(list.json.watches.filter((w: { key?: string }) => w.key === 'stack:race')).toHaveLength(1)
    await api(fred, '/api/account', { method: 'DELETE' })
  })

  it('validates like the REST API: bad input, a channel that is not yours, an unknown placeholder', async () => {
    const bad = await callTool(aliceWrite.token, 'upsert_watch', { key: 'Bad Key!', name: 'x', rules })
    expect(bad.isError).toBe(true)
    expect(bad.text).toContain('stack:api-prod')

    const noRules = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:norules', name: 'x', rules: [] })
    expect(noRules.isError).toBe(true)

    // Bob attaching Alice's channel is the REST API's 422.
    const foreign = await callTool(bobWrite.token, 'upsert_watch', { key: 'stack:foreign', name: 'x', rules, channels: [{ channelId: aliceChannel }] })
    expect(foreign.isError).toBe(true)
    expect(foreign.text).toContain('Unknown channel')
    expect((await callTool(bobRead.token, 'get_watch', { key: 'stack:foreign' })).isError).toBe(true)

    const placeholder = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:badtemplate', name: 'x', rules, channels: [{ channelId: aliceChannel, template: '{{nope}}' }] })
    expect(placeholder.isError).toBe(true)
    expect(placeholder.text).toContain('Unknown placeholder')

    const twice = await callTool(aliceWrite.token, 'upsert_watch', { key: 'stack:twice', name: 'x', rules, channels: [{ channelId: aliceChannel }, { channelId: aliceChannel }] })
    expect(twice.isError).toBe(true)
    expect((await callTool(aliceRead.token, 'get_watch', { key: 'stack:twice' })).isError).toBe(true)
  })

  it('never shows a channel secret', async () => {
    const res = await callTool(aliceRead.token, 'list_channels')
    expect(res.json.channels).toEqual([expect.objectContaining({ id: aliceChannel, type: 'slack', name: 'Alerts' })])
    expect(res.text).not.toContain('hooks.slack.com/services/T000')
    const watch = await callTool(aliceRead.token, 'get_watch', { key: 'stack:keep' })
    expect(watch.text).not.toContain('hooks.slack.com')
  })

  it('previews a watch without saving it, in a shape that can carry more per match', async () => {
    const before = (await callTool(aliceRead.token, 'list_watches')).json.watches.length
    const res = await callTool(aliceRead.token, 'preview_watch', { rules, filters: { minCvss: 7 }, days: 90, limit: 3 })
    expect(res.isError, res.text).toBe(false)
    expect(res.json).toMatchObject({ days: 90, total: expect.any(Number), shown: expect.any(Number), matches: expect.any(Array) })
    expect(res.json.matches.length).toBeLessThanOrEqual(3)
    expect(res.json.shown).toBe(res.json.matches.length)
    for (const match of res.json.matches) expect(match).toMatchObject({ id: expect.any(String), matchedBy: expect.any(String) })
    expect((await callTool(aliceRead.token, 'list_watches')).json.watches).toHaveLength(before)
    expect((await usage(aliceRead.token)).usage.heavy).toBeGreaterThanOrEqual(1)
  })

  it('reads the CVE feed and one record, and flags third-party text', async () => {
    const found = await callTool(aliceRead.token, 'search_cves', { within: '1y', minCvss: 1 })
    expect(found.isError, found.text).toBe(false)
    expect(found.json.notice).toContain('third parties')
    expect(found.json.pageSize).toBe(50)
    for (const item of found.json.items) expect(item.description.length).toBeLessThanOrEqual(160)
    const kev = await callTool(aliceRead.token, 'list_kev', {})
    expect(kev.isError, kev.text).toBe(false)
    for (const item of kev.json.items) expect(item.kevAddedAt).toBeTruthy()

    const missing = await callTool(aliceRead.token, 'get_cve', { id: 'CVE-0000-0000' })
    expect(missing.isError).toBe(true)
    expect(missing.text).toContain('Not found')
    expect((await callTool(aliceRead.token, 'get_cve', { id: 'not an id at all' })).isError).toBe(true)
    if (found.json.items.length) {
      const record = await callTool(aliceRead.token, 'get_cve', { id: found.json.items[0].id })
      expect(record.isError, record.text).toBe(false)
      expect(record.json).toMatchObject({ id: found.json.items[0].id, notice: expect.stringContaining('third parties') })
    }
  })

  it('reports the alerts of a watch by id or key, and the plan and limits', async () => {
    const byKey = await callTool(aliceRead.token, 'get_watch_alerts', { key: 'stack:alice', limit: 5 })
    expect(byKey.isError, byKey.text).toBe(false)
    expect(byKey.json.alerts).toEqual([])
    expect((await callTool(aliceRead.token, 'get_watch_alerts', { id: aliceWatchId })).isError).toBe(false)
    const both = await callTool(aliceRead.token, 'get_watch_alerts', { id: aliceWatchId, key: 'stack:alice' })
    expect(both.isError).toBe(true)
    const own = await usage(aliceRead.token)
    expect(own.limits).toMatchObject({ burstPerMinute: 60, readsPerDay: 2000, heavyPerDay: 30, writesPerDay: 100 })
  })

  it('shows a refused fair-use call as a tool error with the limit, the reset and the plan hint', async () => {
    const carol = await login(`mcpcarol-${Date.now()}`)
    const token = await newToken(carol, { name: 'heavy', scopes: ['read'] })
    const args = { rules, days: 1 }
    for (let i = 0; i < 30; i++) expect((await callTool(token.token, 'preview_watch', args)).isError, `call ${i + 1}`).toBe(false)

    const refused = await callTool(token.token, 'preview_watch', args)
    expect(refused.isError).toBe(true)
    expect(refused.text).toContain('daily limit for heavy')
    expect(refused.text).toContain('30 per day')
    expect(refused.text).toContain('00:00 UTC')
    expect(refused.text).toContain('supporter plan')

    // Other classes, the usage tool and other users are not affected, and the refusal was not counted.
    expect((await callTool(token.token, 'list_watches')).isError).toBe(false)
    const own = await usage(token.token)
    expect(own.usage.heavy).toBe(30)
    expect((await callTool(bobRead.token, 'preview_watch', args)).isError).toBe(false)
    await api(carol, '/api/account', { method: 'DELETE' })
  })

  it('stops a revoked token at once', async () => {
    const dana = await login(`mcpdana-${Date.now()}`)
    const token = await newToken(dana, { name: 'short lived', scopes: ['read'] })
    expect((await callTool(token.token, 'list_watches')).isError).toBe(false)
    expect((await api(dana, `/api/tokens/${token.id}`, { method: 'DELETE' })).status).toBeLessThan(300)
    expect((await rpc(token.token, 'tools/list')).status).toBe(401)
    await api(dana, '/api/account', { method: 'DELETE' })
  })

  it('takes the watch key through the REST API too, and keeps it when the web form saves', async () => {
    const erin = await login(`mcperin-${Date.now()}`)
    const write = await newToken(erin, { name: 'rest', scopes: ['write'] })
    const created = await v1(write.token, '/api/v1/watches', { method: 'POST', body: watchBody({ key: 'rest:one' }) })
    expect(created.status).toBe(201)
    const watch = await created.json() as { id: string, key: string }
    expect(watch.key).toBe('rest:one')

    // The same key twice is a 409, not a second watch and not a 500.
    expect((await v1(write.token, '/api/v1/watches', { method: 'POST', body: watchBody({ key: 'rest:one' }) })).status).toBe(409)
    expect((await v1(write.token, '/api/v1/watches', { method: 'POST', body: watchBody({ key: 'Not Valid' }) })).status).toBe(400)
    // Another user may use it.
    expect((await v1(bobWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody({ key: 'rest:one' }) })).status).toBe(201)

    // The web form never sends a key: saving keeps it, and a PUT without one does too.
    expect((await api(erin, `/api/watches/${watch.id}`, { method: 'PUT', body: watchBody({ name: 'renamed in the app' }) })).status).toBe(200)
    expect((await v1(write.token, `/api/v1/watches/${watch.id}`, { method: 'PUT', body: watchBody({ name: 'renamed again' }) })).status).toBe(200)
    expect(((await (await v1(write.token, `/api/v1/watches/${watch.id}`)).json()) as { key: string }).key).toBe('rest:one')

    // Moving a key onto one that is taken is a 409 as well; null removes it.
    const other = await (await v1(write.token, '/api/v1/watches', { method: 'POST', body: watchBody({ key: 'rest:two' }) })).json() as { id: string }
    expect((await v1(write.token, `/api/v1/watches/${other.id}`, { method: 'PUT', body: watchBody({ key: 'rest:one' }) })).status).toBe(409)
    const cleared = await v1(write.token, `/api/v1/watches/${other.id}`, { method: 'PUT', body: watchBody({ key: null }) })
    expect(cleared.status).toBe(200)
    expect((await cleared.json() as { key: string | null }).key).toBeNull()

    // MCP finds it by the key the REST call set, the account export carries the key, and delete works by key.
    expect((await callTool(write.token, 'get_watch', { key: 'rest:one' })).json).toMatchObject({ id: watch.id })
    expect(await (await api(erin, '/api/account/export')).text()).toContain('rest:one')
    expect((await callTool(write.token, 'delete_watch', { key: 'rest:one' })).json).toEqual({ deleted: true, id: watch.id })
    expect((await callTool(write.token, 'get_watch', { key: 'rest:one' })).isError).toBe(true)
    expect((await callTool(write.token, 'delete_watch', { key: 'rest:one' })).isError).toBe(true)
    await api(erin, '/api/account', { method: 'DELETE' })
  })
})
