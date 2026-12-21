import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { describe, expect, it } from 'vitest'
import { tokenScopes } from '../../shared/api-auth'
import { alertView, channelsToLinks, clip, compact, cveListItem, cveRecordView, cveSearchFromInput, insightNotice, mcpToolNames, mcpTools, profileSchemaView, untrustedNotice, watchView } from '../../shared/mcp'
import { profileFactIds } from '../../shared/profile'
import { verdictRuleIds } from '../../shared/verdict'
import { defaultFilters } from '../../shared/types'
import { filtersPatchSchema, filtersSchema, watchInputSchema, watchKeyPattern, watchKeySchema } from '../../shared/validation'
import { buildMcpServer } from '../../server/utils/mcp'
import type { AuthContext } from '../../server/utils/auth'

const channelA = '3f2b1c1e-1111-4111-8111-111111111111'
const channelB = '3f2b1c1e-2222-4222-8222-222222222222'

describe('watch key', () => {
  it.each(['stack:api-prod', 'a', '0day', 'team.web_app-2', 'a'.repeat(64)])('accepts %s', (key) => {
    expect(watchKeySchema.safeParse(key).success).toBe(true)
  })

  it.each(['', ':api', '-api', '_api', '.api', 'Stack:api', 'api prod', 'api/prod', 'api\nprod', 'a'.repeat(65), 'stack:api-prod\n', 'ctrl\u0000'])('rejects %j', (key) => {
    expect(watchKeySchema.safeParse(key).success).toBe(false)
    expect(watchKeyPattern.test(key)).toBe(false)
  })

  it('is optional on a watch, nullable to remove it, and untouched when left out', () => {
    const base = { name: 'API', rules: [{ type: 'keyword', value: 'keycloak' }], filters: defaultFilters, mode: 'instant', digestHour: 7, channelIds: [] }
    expect(watchInputSchema.parse(base).key).toBeUndefined()
    expect(watchInputSchema.parse({ ...base, key: null }).key).toBeNull()
    expect(watchInputSchema.parse({ ...base, key: 'stack:api' }).key).toBe('stack:api')
    expect(watchInputSchema.safeParse({ ...base, key: 'Not Valid' }).success).toBe(false)
  })
})

describe('filter patch', () => {
  it('has a field for every watch filter, so a new filter cannot be forgotten', () => {
    const patch = filtersPatchSchema as unknown as { shape: Record<string, unknown> }
    expect(Object.keys(patch.shape).sort()).toEqual(Object.keys(filtersSchema.shape).sort())
  })

  it('does not bring back a default for a key that was left out', () => {
    expect(filtersPatchSchema.parse({ minCvss: 7 })).toEqual({ minCvss: 7 })
    expect(filtersPatchSchema.parse({})).toEqual({})
    // A partial of the plain schema would answer { networkOnly: false } and undo a stored true.
    expect(filtersSchema.partial().parse({})).toEqual({ networkOnly: false, noPrivileges: false, noUserInteraction: false, kevBypass: true, includeUnscoredEpss: true, conditions: [], match: 'all' })
  })

  it('still checks the values that are sent', () => {
    expect(filtersPatchSchema.safeParse({ minCvss: 11 }).success).toBe(false)
    expect(filtersPatchSchema.safeParse({ networkOnly: 'yes' }).success).toBe(false)
  })
})

describe('channelsToLinks', () => {
  it('derives the channel ids and the routes from one array', () => {
    const channels = [
      { channelId: channelA, conditions: [{ field: 'kev' as const, op: 'eq' as const, value: true }], template: '{{id}} is exploited' },
      { channelId: channelB, conditions: [], template: null },
    ]
    expect(channelsToLinks(channels)).toEqual({ channelIds: [channelA, channelB], routes: channels })
    expect(channelsToLinks([])).toEqual({ channelIds: [], routes: [] })
  })

  it('fits the watch schema, which refuses a channel listed twice like the REST API does', () => {
    const base = { name: 'API', rules: [{ type: 'keyword', value: 'keycloak' }], filters: defaultFilters, mode: 'instant', digestHour: 7 }
    const once = [{ channelId: channelA, conditions: [], template: null }]
    expect(watchInputSchema.safeParse({ ...base, ...channelsToLinks(once) }).success).toBe(true)
    expect(watchInputSchema.safeParse({ ...base, ...channelsToLinks([...once, ...once]) }).success).toBe(false)
  })

  it('takes the route conditions and template through the same validation as the REST body', () => {
    const upsert = mcpTools.upsert_watch.input
    const ok = upsert.safeParse({ key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }], channels: [{ channelId: channelA, conditions: [{ field: 'severity', op: 'gte', value: 'high' }], template: '{{id}}' }] })
    expect(ok.success).toBe(true)
    expect(upsert.safeParse({ key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }], channels: [{ channelId: channelA, template: '{{nope}}' }] }).success).toBe(false)
    expect(upsert.safeParse({ key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }], channels: [{ channelId: 'not-a-uuid' }] }).success).toBe(false)
    expect(upsert.safeParse({ key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }], channels: [{ channelId: channelA, conditions: [{ field: 'severity', op: 'gte', value: 'enormous' }] }] }).success).toBe(false)
  })
})

describe('profile_schema', () => {
  const view = profileSchemaView()

  it('lists every profile fact with its type and meaning', () => {
    expect(view.facts.map(f => f.id)).toEqual(profileFactIds)
    for (const fact of view.facts) {
      expect(fact.description, fact.id).toBeTruthy()
      expect(['boolean', 'string[]']).toContain(fact.type)
    }
    expect(view.facts.find(f => f.id === 'os')?.allowedValues).toContain('linux')
    expect(view.facts.find(f => f.id === 'internet_facing')?.allowedValues).toEqual([true, false])
  })

  it('lists the rules, the verdicts and the triage modes', () => {
    expect(view.rules.map(r => r.id)).toEqual([...verdictRuleIds])
    expect(view.verdicts).toEqual(['relevant', 'unsure', 'not_relevant'])
    expect(view.aiTriage.map(m => m.mode)).toEqual(['off', 'label', 'downgrade', 'suppress'])
    expect(view.notice).toContain('rules nothing out')
  })

  it('is what upsert_watch and preview_watch accept: the same keys, nothing else', () => {
    const upsert = mcpTools.upsert_watch.input
    const base = { key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }] }
    const all = Object.fromEntries(view.facts.map(f => [f.id, f.type === 'boolean' ? true : f.id === 'os' ? ['linux'] : ['saml']]))
    expect(upsert.safeParse({ ...base, profile: all }).success).toBe(true)
    expect(upsert.safeParse({ ...base, profile: { internet_facing: null, modules: [] } }).success).toBe(true)
    expect(upsert.safeParse({ ...base, profile: { made_up: true } }).success).toBe(false)
    expect(upsert.safeParse({ ...base, profile: { internet_facing: 'yes' } }).success).toBe(false)
  })
})

describe('upsert_watch relevance check input', () => {
  const upsert = mcpTools.upsert_watch.input
  const base = { key: 'stack:x', name: 'X', rules: [{ type: 'keyword', value: 'keycloak' }] }

  it('takes an aiTriage mode and refuses an unknown one', () => {
    for (const mode of ['off', 'label', 'downgrade', 'suppress']) expect(upsert.safeParse({ ...base, aiTriage: mode }).success, mode).toBe(true)
    expect(upsert.safeParse({ ...base, aiTriage: 'block' }).success).toBe(false)
    expect(upsert.parse(base)).not.toHaveProperty('aiTriage')
  })

  it('takes a route match of all or any and defaults to all', () => {
    const route = (extra: object) => ({ ...base, channels: [{ channelId: channelA, conditions: [{ field: 'kev', op: 'eq', value: true }], ...extra }] })
    expect(upsert.parse(route({})).channels![0]!.match).toBe('all')
    expect(upsert.parse(route({ match: 'any' })).channels![0]!.match).toBe('any')
    expect(upsert.safeParse(route({ match: 'some' })).success).toBe(false)
  })
})

describe('tool table', () => {
  it('lists exactly the planned tools', () => {
    expect([...mcpToolNames].sort()).toEqual([
      'delete_watch', 'get_cve', 'get_usage', 'get_watch', 'get_watch_alerts', 'list_channels', 'list_kev', 'list_watches', 'preview_watch', 'profile_schema', 'search_cves', 'send_test_checkin', 'send_test_message', 'update_channel', 'upsert_watch',
    ])
    expect(mcpTools.profile_schema).toMatchObject({ scope: 'read', cls: 'reads' })
    // It posts to a real channel, so it needs write access and is counted as a write.
    expect(mcpTools.send_test_message).toMatchObject({ scope: 'write', cls: 'writes' })
    expect(mcpTools.send_test_checkin).toMatchObject({ scope: 'write', cls: 'writes' })
    expect(mcpTools.update_channel).toMatchObject({ scope: 'write', cls: 'writes' })
  })

  it('marks only the test sends as reaching outside CveWatch', () => {
    expect(mcpToolNames.filter(name => mcpTools[name].annotations.openWorldHint).sort()).toEqual(['send_test_checkin', 'send_test_message'])
  })

  it('checks channel texts against their own placeholders', () => {
    const channelId = '00000000-0000-4000-8000-000000000000'
    const input = mcpTools.update_channel.input
    expect(input.safeParse({ channelId, checkinTemplate: '{{alertsText}}{{#quiet}} q{{/quiet}}' }).success).toBe(true)
    expect(input.safeParse({ channelId, checkinTemplate: '{{title}}' }).success).toBe(false)
    expect(input.safeParse({ channelId, template: '{{alerts}}' }).success).toBe(false)
    expect(input.parse({ channelId, checkinTemplate: ' ' }).checkinTemplate).toBeNull()
    // Turning a disabled channel back on stays in the web app.
    expect('enable' in input.parse({ channelId, enable: true })).toBe(false)
    expect(mcpTools.send_test_checkin.input.safeParse({ channelId, sample: 'kev' }).success).toBe(false)
  })

  it('lets send_test_message pick a sample alert', () => {
    const input = mcpTools.send_test_message.input
    const channelId = '00000000-0000-4000-8000-000000000000'
    expect(input.parse({ channelId, sample: 'release' }).sample).toBe('release')
    expect(input.safeParse({ channelId, sample: 'other' }).success).toBe(false)
  })

  it.each(mcpToolNames)('%s has a description, a title, a schema, a scope and a class', (name) => {
    const tool = mcpTools[name]
    expect(tool.title.length).toBeGreaterThan(5)
    expect(tool.description.length).toBeGreaterThan(80)
    expect(tool.input.shape).toBeDefined()
    expect(tokenScopes).toContain(tool.scope)
    expect(['reads', 'heavy', 'writes', 'meta']).toContain(tool.cls)
    expect(name).toMatch(/^[a-z]+(_[a-z]+)*$/)
  })

  it('describes every argument, so an agent knows what to send', () => {
    for (const name of mcpToolNames) {
      const shape = mcpTools[name].input.shape as Record<string, { description?: string }>
      for (const [field, schema] of Object.entries(shape)) {
        expect(schema.description, `${name}.${field}`).toBeTruthy()
      }
    }
  })

  it('keeps writes on the write scope and the writes class, and everything else readable', () => {
    for (const name of mcpToolNames) {
      const tool = mcpTools[name]
      if (tool.annotations.readOnlyHint) expect(tool.scope, name).toBe('read')
      else expect([tool.scope, tool.cls], name).toEqual(['write', 'writes'])
    }
    expect(mcpTools.preview_watch.cls).toBe('heavy')
    expect(mcpTools.get_usage.cls).toBe('meta')
    expect(mcpTools.delete_watch.annotations).toMatchObject({ destructiveHint: true })
  })

  it('never uses dashes or emoji in what an agent reads', () => {
    for (const name of mcpToolNames) {
      const text = JSON.stringify(mcpTools[name])
      // By code point: 0x2013 and 0x2014 are the en and em dash.
      const bad = [...text].filter(ch => ch.codePointAt(0) === 0x2013 || ch.codePointAt(0) === 0x2014 || /\p{Extended_Pictographic}/u.test(ch))
      expect(bad, name).toEqual([])
    }
  })
})

describe('the server', () => {
  const auth: AuthContext = { userId: '00000000-0000-4000-8000-000000000001', kind: 'token', plan: 'free', scopes: ['read'], tokenId: null }

  async function connected() {
    const server = buildMcpServer(auth)
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair()
    await server.connect(serverSide)
    const client = new Client({ name: 'test', version: '1' })
    await client.connect(clientSide)
    return client
  }

  it('registers every tool with a description and a JSON schema for its input', async () => {
    const client = await connected()
    const { tools } = await client.listTools()
    expect(tools.map(t => t.name).sort()).toEqual([...mcpToolNames].sort())
    for (const tool of tools) {
      expect(tool.description, tool.name).toBeTruthy()
      expect(tool.inputSchema.type, tool.name).toBe('object')
      expect(tool.annotations, tool.name).toBeDefined()
    }
    const upsert = tools.find(t => t.name === 'upsert_watch')!
    expect(upsert.inputSchema.required).toEqual(expect.arrayContaining(['key', 'name', 'rules']))
    expect(Object.keys(upsert.inputSchema.properties!)).toEqual(expect.arrayContaining(['filters', 'channels', 'mode', 'digestHour', 'enabled']))
    expect(client.getServerVersion()).toMatchObject({ name: 'cvewatch', version: expect.stringMatching(/^\d+\.\d+\.\d+/) })
    await client.close()
  })

  it('answers a bad argument with a tool error before anything is counted', async () => {
    const client = await connected()
    const res = await client.callTool({ name: 'get_watch', arguments: {} })
    expect(res.isError).toBe(true)
    expect((res.content as { text: string }[])[0]!.text).toContain('exactly one of id or key')
    const bad = await client.callTool({ name: 'upsert_watch', arguments: { key: 'No Good', name: 'x', rules: [{ type: 'keyword', value: 'keycloak' }] } })
    expect(bad.isError).toBe(true)
    await client.close()
  })

  it('refuses a write on a read token without touching the database', async () => {
    const client = await connected()
    const res = await client.callTool({ name: 'delete_watch', arguments: { key: 'stack:x' } })
    expect(res.isError).toBe(true)
    expect((res.content as { text: string }[])[0]!.text).toContain('no write access')
    await client.close()
  })
})

describe('cveSearchFromInput', () => {
  it('turns the agent friendly flags into the feed\'s own query values', () => {
    const parsed = cveSearchFromInput({ q: 'keycloak', minCvss: 7, includeUnscored: true, ransomware: true, vendor: ['red hat'], page: 2 })
    expect(parsed).toMatchObject({ q: 'keycloak', minCvss: 7, unscored: '1', ransomware: '1', vendor: ['red hat'], page: 2 })
    expect(cveSearchFromInput({ page: 1 })).toMatchObject({ page: 1 })
    expect(cveSearchFromInput({ page: 1, includeUnscored: false })).not.toHaveProperty('unscored')
  })
})

describe('compact output', () => {
  it('leaves out what is empty', () => {
    expect(compact({ a: 1, b: null, c: undefined, d: [], e: [0], f: '', g: false })).toEqual({ a: 1, e: [0], f: '', g: false })
  })

  it('clips long text with an ellipsis and leaves short text alone', () => {
    expect(clip('short', 10)).toBe('short')
    expect(clip('a'.repeat(50), 20)).toHaveLength(20)
    expect(clip('a'.repeat(50), 20).endsWith('...')).toBe(true)
  })

  const listed = {
    id: 'CVE-2026-0001',
    title: 'Keycloak: something',
    description: 'x'.repeat(500),
    publishedAt: '2026-12-01T00:00:00.000Z',
    cvssScore: 9.8,
    cvssSeverity: 'CRITICAL',
    kevAddedAt: null,
    epss: null,
    affected: [{ vendor: 'Red Hat', product: 'Keycloak' }, { vendor: 'Red Hat', product: 'Keycloak' }, { vendor: 'Red Hat', product: 'RHSSO' }],
    names: [],
  }

  it('shortens a listed CVE, drops its nulls and repeated products', () => {
    const item = cveListItem(listed)
    expect(item.description).toHaveLength(160)
    expect(item.affected).toEqual(['Red Hat/Keycloak', 'Red Hat/RHSSO'])
    expect(item).not.toHaveProperty('kevAddedAt')
    expect(item).not.toHaveProperty('names')
    expect(cveListItem({ ...listed, matchedBy: 'keyword "keycloak"' })).toMatchObject({ matchedBy: 'keyword "keycloak"' })
  })

  it('shows a full record with its lists capped and the third-party warning', () => {
    const view = cveRecordView({
      ...listed,
      state: 'PUBLISHED',
      updatedAt: null,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cvssAv: 'N',
      cvssAc: 'L',
      cvssAt: null,
      cvssPr: 'N',
      cvssUi: 'N',
      cvssScope: 'U',
      cwes: ['CWE-287'],
      affected: Array.from({ length: 30 }, (_, i) => ({ vendor: 'v', product: `p${i}` })),
      packages: [{ ecosystem: 'maven', name: 'a:b' }],
      ghsaPackages: [{ ecosystem: 'npm', name: 'lodash', patched: '4.17.21' }],
      references: Array.from({ length: 20 }, (_, i) => ({ url: `https://example.org/${i}` })),
      epssPercentile: 0.5,
      ghsaIds: [],
    })
    expect(view.notice).toBe(untrustedNotice)
    expect(view.affected).toHaveLength(20)
    expect(view.affectedOmitted).toBe(10)
    expect(view.references).toHaveLength(15)
    expect(view.referencesOmitted).toBe(5)
    expect(view.packages).toEqual([{ ecosystem: 'npm', name: 'lodash', patched: '4.17.21' }, { ecosystem: 'maven', name: 'a:b' }])
    expect(view.cvss).toEqual({ score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', attackVector: 'N', attackComplexity: 'L', privilegesRequired: 'N', userInteraction: 'N', scope: 'U' })
    expect(view.description).toHaveLength(500)
  })

  it('shows a watch with its channels in the shape upsert_watch takes', () => {
    const route = { channelId: channelA, conditions: [], match: 'all', template: null }
    const view = watchView({
      id: 'w1', key: null, name: 'API', enabled: true, mode: 'instant', digestHour: 7,
      rules: [{ type: 'keyword', value: 'keycloak' }], filters: { minCvss: 7 }, routes: [route],
      createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
    })
    expect(view).not.toHaveProperty('key')
    expect(view.channels).toEqual([route])
    expect(view.filters).toEqual({ ...defaultFilters, minCvss: 7 })
    expect(watchView({ ...view, key: 'stack:api', routes: [], createdAt: '', updatedAt: '', id: 'w1', name: 'API', enabled: true, mode: 'instant', digestHour: 7, rules: [], filters: {} })).toMatchObject({ key: 'stack:api' })
  })

  it('shows the insight of a CVE with a note that a model wrote it', () => {
    const base = { ...listed, state: 'PUBLISHED', updatedAt: null, cvssVector: null, cvssAv: null, cvssAc: null, cvssAt: null, cvssPr: null, cvssUi: null, cvssScope: null, cwes: [], packages: [], ghsaPackages: [], references: [], epssPercentile: null, ghsaIds: [] }
    expect(cveRecordView({ ...base, insight: null })).not.toHaveProperty('insight')
    const insight = { summary: 'Remote code execution in the login form.', attackPath: 'network', flags: { requiresAuth: false }, conflict: false, model: 'claude-test', aiGenerated: true as const }
    const view = cveRecordView({ ...base, insight })
    expect(view.insight).toMatchObject({ summary: insight.summary, model: 'claude-test', aiGenerated: true, notice: insightNotice })
    expect(insightNotice).toContain('can be wrong')
  })

  it('carries a verdict on a listed CVE only when there is one', () => {
    expect(cveListItem(listed)).not.toHaveProperty('verdict')
    const verdict = { value: 'not_relevant' as const, rule: 'local_only', reason: 'Needs a local shell.', facts: ['untrusted_shell_access'] }
    expect(cveListItem({ ...listed, verdict })).toMatchObject({ verdict })
  })

  it('shows the outcome, verdict and feedback of an alert', () => {
    const base = { id: 'a', kind: 'cve', subjectKey: 'CVE-1', matchedBy: 'keyword "x"', createdAt: '2026-12-01', cveTitle: null, cvssScore: null, cvssSeverity: null, releaseUrl: null }
    const verdict = { value: 'unsure', rule: 'no_insight', reason: 'No analysis yet.', facts: [] as string[], reasonKey: 'verdict.reason.no_insight' }
    const view = alertView({ ...base, outcome: 'sent', triageStatus: 'done', verdict, feedback: 'wrong' })
    expect(view).toMatchObject({ outcome: 'sent', feedback: 'wrong', verdict: { value: 'unsure', rule: 'no_insight', reason: 'No analysis yet.' } })
    // The localisation key is for the web app; an agent reads the English reason.
    expect(view.verdict).not.toHaveProperty('reasonKey')
    expect(alertView({ ...base, verdict: null })).not.toHaveProperty('verdict')
  })

  it('renames the alert subject and keeps only what is set', () => {
    expect(alertView({ id: 'a', kind: 'cve', subjectKey: 'CVE-1', matchedBy: 'keyword "x"', createdAt: '2026-12-01', cveTitle: null, cvssScore: null, cvssSeverity: null, releaseUrl: null }))
      .toEqual({ id: 'a', kind: 'cve', subject: 'CVE-1', matchedBy: 'keyword "x"', createdAt: '2026-12-01' })
  })
})

describe('watch view with the relevance check', () => {
  const route = { channelId: channelA, conditions: [{ field: 'kev', op: 'eq', value: true }], match: 'any', template: null }
  const watch = {
    id: 'w1', key: 'stack:api', name: 'API', enabled: true, mode: 'instant', digestHour: 7,
    rules: [{ type: 'keyword', value: 'keycloak' }], filters: { minCvss: 7 }, routes: [route],
    createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
  }

  it('shows the profile, the triage mode and the route match, so an agent can diff before it upserts', () => {
    const view = watchView({ ...watch, aiTriage: 'downgrade', profile: { internet_facing: true, modules: ['saml'] } })
    expect(view.aiTriage).toBe('downgrade')
    expect(view.profile).toEqual({ internet_facing: true, modules: ['saml'] })
    expect(view.channels).toEqual([route])
    expect(view.channels![0]).toMatchObject({ match: 'any' })
  })

  it('leaves out an empty profile, and shows the mode whatever it is', () => {
    expect(watchView({ ...watch, aiTriage: 'off', profile: {} })).not.toHaveProperty('profile')
    expect(watchView({ ...watch, aiTriage: 'off', profile: {} }).aiTriage).toBe('off')
    expect(watchView(watch)).not.toHaveProperty('profile')
  })

  it('reads back as an upsert_watch input: what the view shows, the tool accepts', () => {
    const view = watchView({ ...watch, aiTriage: 'suppress', profile: { untrusted_shell_access: false, os: ['linux'] } })
    const parsed = mcpTools.upsert_watch.input.safeParse({ key: view.key, name: view.name, rules: view.rules, channels: view.channels, profile: view.profile, aiTriage: view.aiTriage })
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true)
  })
})
