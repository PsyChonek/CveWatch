import { eq } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { schema, useDb } from '../../server/utils/db'
import { ensureInsight } from '../../server/utils/insight'
import type { InsightClient } from '../../server/utils/insight'
import { api, base, callTool, filters, login, newToken, v1 } from './helpers'

// What the preview of /api/v1 and MCP says about a match under a proposed profile and
// triage mode. The insight is stored from here with a stand-in client (the server has no
// key and never calls a model); the preview reads it back.
//   CVEWATCH_TEST_URL=http://localhost:3000 NUXT_DATABASE_URL=... pnpm test:db
const hasDb = Boolean(process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL)
const run = base && hasDb ? describe : describe.skip

const word = `zzprev${Date.now().toString(36)}`
const localCve = `CVE-2099-${Date.now() % 100000}8`
const bareCve = `CVE-2099-${Date.now() % 100000}9`
const rules = [{ type: 'keyword', value: word }]

const localAnswer = { summary: 'A local user can read other users files.', attack_path: 'local', local_only: true, requires_auth: true, requires_admin: null, requires_user_interaction: null, requires_non_default_config: null, requires_feature: [], component: 'fs' }

run('preview with a verdict', () => {
  const db = useDb()
  let alice: string
  let read: Awaited<ReturnType<typeof newToken>>
  let write: Awaited<ReturnType<typeof newToken>>

  const cveRow = (id: string) => ({
    id,
    state: 'PUBLISHED' as const,
    title: `Probe ${word}`,
    description: `A probe for ${word}, ${id}`,
    publishedAt: new Date(),
    cvssScore: 7.8,
    cvssSeverity: 'HIGH',
    cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    cvssAv: 'L',
    haystack: word,
  })

  beforeAll(async () => {
    alice = await login(`prevalice-${Date.now()}`)
    read = await newToken(alice, { name: 'prev read', scopes: ['read'] })
    write = await newToken(alice, { name: 'prev write', scopes: ['write'] })
    await db.insert(schema.cves).values([cveRow(localCve), cveRow(bareCve)])
    const create = vi.fn(async (_params: unknown) => ({ content: [{ type: 'text', text: JSON.stringify(localAnswer) }], stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } }))
    // Only the first CVE gets an insight; the second has none, which reads as unsure.
    expect(await ensureInsight(localCve, { client: { messages: { create } } as unknown as InsightClient })).not.toBeNull()
  })

  afterAll(async () => {
    vi.unstubAllEnvs()
    await db.delete(schema.cves).where(eq(schema.cves.haystack, word))
    if (alice) await api(alice, '/api/account', { method: 'DELETE' })
  })

  const matches = (json: { matches: { id: string, verdict?: { value: string, rule: string }, delivery?: string }[] }) => new Map(json.matches.map(m => [m.id, m]))

  it('MCP: the facts you propose decide the verdict of each match', async () => {
    const plain = await callTool(read.token, 'preview_watch', { rules, days: 30 })
    expect(plain.isError, plain.text).toBe(false)
    // Nothing known: nothing can be ruled out.
    expect(matches(plain.json).get(localCve)).toMatchObject({ verdict: { value: 'unsure', rule: 'no_rule' }, delivery: 'sent' })
    expect(matches(plain.json).get(bareCve)).toMatchObject({ verdict: { value: 'unsure', rule: 'no_insight' } })

    const proposed = await callTool(read.token, 'preview_watch', { rules, days: 30, profile: { untrusted_shell_access: false } })
    expect(matches(proposed.json).get(localCve)).toMatchObject({ verdict: { value: 'not_relevant', rule: 'local_only', facts: ['untrusted_shell_access'] }, delivery: 'sent' })
    // The CVE without an analysis stays unsure whatever the profile says.
    expect(matches(proposed.json).get(bareCve)).toMatchObject({ verdict: { value: 'unsure' } })
  })

  it('MCP: the triage mode says what would happen to each match, with counts', async () => {
    const preview = (aiTriage: string) => callTool(read.token, 'preview_watch', { rules, days: 30, profile: { untrusted_shell_access: false }, aiTriage })
    const suppress = await preview('suppress')
    expect(matches(suppress.json).get(localCve)!.delivery).toBe('not_sent')
    expect(matches(suppress.json).get(bareCve)!.delivery).toBe('sent')
    expect(suppress.json.triage).toEqual({ mode: 'suppress', verdicts: { relevant: 0, unsure: 1, not_relevant: 1 }, deliveries: { sent: 1, digest: 0, not_sent: 1 } })

    expect(matches((await preview('downgrade')).json).get(localCve)!.delivery).toBe('digest')
    expect(matches((await preview('label')).json).get(localCve)!.delivery).toBe('sent')
    expect(matches((await preview('off')).json).get(localCve)!.delivery).toBe('sent')
  })

  it('MCP: null forgets a fact, and a made-up fact or mode is an error', async () => {
    const forgotten = await callTool(read.token, 'preview_watch', { rules, days: 30, profile: { untrusted_shell_access: null } })
    expect(matches(forgotten.json).get(localCve)!.verdict).toMatchObject({ value: 'unsure' })
    expect((await callTool(read.token, 'preview_watch', { rules, profile: { made_up: true } })).isError).toBe(true)
    expect((await callTool(read.token, 'preview_watch', { rules, aiTriage: 'block' })).isError).toBe(true)
  })

  it('MCP: a preview does not save the profile it was given', async () => {
    const created = await callTool(write.token, 'upsert_watch', { key: 'stack:prev', name: 'Prev', rules, enabled: false })
    await callTool(read.token, 'preview_watch', { rules, profile: { untrusted_shell_access: false }, aiTriage: 'suppress' })
    const watch = await callTool(read.token, 'get_watch', { id: created.json.watch.id })
    expect(watch.json).not.toHaveProperty('profile')
    expect(watch.json.aiTriage).toBe('label')
  })

  it('REST: adds verdicts only when a profile or a mode is sent, and takes a patch', async () => {
    const post = (token: string | null, body: unknown) => v1(token, '/api/v1/watches/preview', { method: 'POST', body: JSON.stringify(body) })
    const plain = await (await post(read.token, { rules, filters, days: 30 })).json() as { items: { id: string, verdict?: unknown }[], triage?: unknown }
    expect(plain.items.length).toBeGreaterThanOrEqual(2)
    for (const item of plain.items) expect(item).not.toHaveProperty('verdict')
    expect(plain).not.toHaveProperty('triage')

    const withProfile = await (await post(read.token, { rules, filters, days: 30, profile: { untrusted_shell_access: false }, aiTriage: 'suppress' })).json() as { items: { id: string, verdict?: { value: string }, delivery?: string }[], triage: { mode: string } }
    const local = withProfile.items.find(i => i.id === localCve)
    expect(local).toMatchObject({ verdict: { value: 'not_relevant' }, delivery: 'not_sent' })
    expect(withProfile.triage.mode).toBe('suppress')

    const onlyMode = await (await post(read.token, { rules, filters, days: 30, aiTriage: 'downgrade' })).json() as { items: { id: string, verdict?: { value: string } }[] }
    expect(onlyMode.items.find(i => i.id === localCve)!.verdict).toMatchObject({ value: 'unsure' })

    expect((await post(read.token, { rules, filters, profile: { made_up: true } })).status).toBe(400)
    expect((await post(read.token, { rules, filters, aiTriage: 'block' })).status).toBe(400)
    expect((await post(null, { rules, filters })).status).toBe(403)
  })

  it('REST: the web preview of the landing page is unchanged and takes no profile', async () => {
    const res = await api(null, '/api/watches/preview', { method: 'POST', body: JSON.stringify({ rules, filters, days: 30, profile: { untrusted_shell_access: false } }) })
    expect(res.status).toBe(200)
    const body = await res.json() as { items: { id: string, verdict?: unknown }[] }
    expect(body.items.length).toBeGreaterThanOrEqual(2)
    for (const item of body.items) expect(item).not.toHaveProperty('verdict')
  })
})
