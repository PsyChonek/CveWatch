import { eq, inArray } from 'drizzle-orm'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { insightPromptVersion } from '../../shared/insight'
import { defaultFilters } from '../../shared/types'
import { computeVerdict } from '../../shared/verdict'
import { schema, useDb } from '../../server/utils/db'
import { defaultInsightModel, ensureInsight, getInsight, insightCandidates } from '../../server/utils/insight'
import type { InsightClient } from '../../server/utils/insight'
import { toMatchable } from '../../server/utils/store'

// Talks to the database directly, like tests/db/dispatch.test.ts, and never to the real
// model: the client is a stand-in that counts its calls.
//   NUXT_DATABASE_URL=postgres://... pnpm test:db
// Everything it creates is CVE-2099-* rows, plus one throwaway user for the alert.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const tag = `zzinsight${Date.now().toString(36)}`
const base = Date.now() % 100000
const ids = {
  plain: `CVE-2099-${base}1`,
  changed: `CVE-2099-${base}2`,
  conflict: `CVE-2099-${base}3`,
  failing: `CVE-2099-${base}4`,
  capped: `CVE-2099-${base}5`,
  kev: `CVE-2099-${base}6`,
  oldKev: `CVE-2099-${base}7`,
  rejected: `CVE-2099-${base}8`,
  alerted: `CVE-2099-${base}9`,
  quiet: `CVE-2099-${base}0`,
}

const answer = {
  summary: 'The SAML broker accepts a forged assertion, so a remote attacker can sign in as any user.',
  attack_path: 'network',
  local_only: false,
  requires_auth: false,
  requires_admin: null,
  requires_user_interaction: null,
  requires_non_default_config: null,
  requires_feature: ['saml'],
  component: 'keycloak-services',
}

function fakeClient(reply: Record<string, unknown> | Error | string = answer) {
  const create = vi.fn(async (_params: unknown) => {
    if (reply instanceof Error) throw reply
    return {
      content: [{ type: 'text', text: typeof reply === 'string' ? reply : JSON.stringify(reply) }],
      stop_reason: 'end_turn',
      usage: { input_tokens: 650, output_tokens: 190 },
    }
  })
  return { client: { messages: { create } } as unknown as InsightClient, create }
}

run('CVE insights', () => {
  const db = useDb()
  let userId: string

  function cveRow(id: string, over: Partial<typeof schema.cves.$inferInsert> = {}): typeof schema.cves.$inferInsert {
    return {
      id,
      state: 'PUBLISHED',
      title: `Probe ${tag}`,
      description: `A probe for ${tag}, ${id}`,
      publishedAt: new Date(),
      updatedAt: new Date('2099-06-01T00:00:00Z'),
      cvssScore: 7.5,
      cvssSeverity: 'HIGH',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      cvssAv: 'N',
      haystack: tag,
      ...over,
    }
  }

  beforeAll(async () => {
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', '')
    vi.stubEnv('NUXT_AI_INSIGHT_DAILY_CAP', '')
    const [user] = await db.insert(schema.users).values({ provider: 'test', providerId: tag, name: tag }).returning()
    userId = user!.id
    // A team of its own with the user's id, like the migration gives existing users.
    await db.insert(schema.teams).values({ id: userId, name: tag, ownerId: userId })
    await db.insert(schema.cves).values([
      cveRow(ids.plain),
      cveRow(ids.changed),
      cveRow(ids.conflict),
      cveRow(ids.failing),
      cveRow(ids.capped),
      cveRow(ids.kev, { kevAddedAt: new Date().toISOString().slice(0, 10) }),
      cveRow(ids.oldKev, { kevAddedAt: '2020-01-01' }),
      cveRow(ids.rejected, { state: 'REJECTED', kevAddedAt: new Date().toISOString().slice(0, 10) }),
      cveRow(ids.alerted),
      cveRow(ids.quiet),
    ])
    const [watch] = await db.insert(schema.watches).values({ teamId: userId, userId, name: tag, rules: [{ type: 'keyword', value: tag }], filters: defaultFilters, mode: 'instant', digestHour: 7 }).returning()
    await db.insert(schema.alerts).values({ watchId: watch!.id, kind: 'cve', subjectKey: ids.alerted, cveId: ids.alerted, matchedBy: 'keyword' })
  })

  afterEach(() => {
    vi.stubEnv('NUXT_ANTHROPIC_API_KEY', '')
    vi.stubEnv('NUXT_AI_INSIGHT_DAILY_CAP', '')
  })

  afterAll(async () => {
    vi.unstubAllEnvs()
    if (userId) await db.delete(schema.teams).where(eq(schema.teams.id, userId))
    if (userId) await db.delete(schema.users).where(eq(schema.users.id, userId))
    await db.delete(schema.cves).where(inArray(schema.cves.id, Object.values(ids)))
  })

  it('makes no call and no row while the feature is off', async () => {
    expect(await ensureInsight(ids.plain)).toBeNull()
    expect(await getInsight(ids.plain)).toBeNull()
    expect(await ensureInsight('CVE-2099-0')).toBeNull()
  })

  it('stores one insight, then reuses it without asking again', async () => {
    const { client, create } = fakeClient()
    const first = await ensureInsight(ids.plain, { client })
    expect(first).toMatchObject({ cveId: ids.plain, conflict: false, model: defaultInsightModel, promptVersion: insightPromptVersion })
    expect(first!.fields.requires_feature).toEqual(['saml'])
    expect(create).toHaveBeenCalledTimes(1)

    const [row] = await db.select().from(schema.cveInsights).where(eq(schema.cveInsights.cveId, ids.plain))
    expect(row).toMatchObject({ model: defaultInsightModel, inputTokens: 650, outputTokens: 190, conflict: false })

    const again = await ensureInsight(ids.plain, { client })
    expect(again!.createdAt.getTime()).toBe(first!.createdAt.getTime())
    expect(create).toHaveBeenCalledTimes(1)
    expect((await getInsight(ids.plain))!.fields.summary).toBe(answer.summary)
  })

  it('sends the public text of the CVE and nothing of a user', async () => {
    const { client, create } = fakeClient()
    await ensureInsight(ids.changed, { client })
    const params = JSON.stringify(create.mock.calls[0]![0])
    expect(params).toContain(ids.changed)
    expect(params).toContain(`A probe for ${tag}`)
    expect(params).not.toContain(userId)
  })

  it('computes again when the description changes, and when the prompt version moves on', async () => {
    const { client, create } = fakeClient()
    await ensureInsight(ids.changed, { client })
    expect(create).not.toHaveBeenCalled()

    await db.update(schema.cves).set({ description: `Reworded for ${tag}, ${ids.changed}` }).where(eq(schema.cves.id, ids.changed))
    expect(await getInsight(ids.changed)).toBeNull()
    const recomputed = await ensureInsight(ids.changed, { client })
    expect(recomputed).not.toBeNull()
    expect(create).toHaveBeenCalledTimes(1)
    expect(await getInsight(ids.changed)).not.toBeNull()

    await db.update(schema.cveInsights).set({ promptVersion: insightPromptVersion - 1 }).where(eq(schema.cveInsights.cveId, ids.changed))
    expect(await getInsight(ids.changed)).toBeNull()
    await ensureInsight(ids.changed, { client })
    expect(create).toHaveBeenCalledTimes(2)
    const [row] = await db.select().from(schema.cveInsights).where(eq(schema.cveInsights.cveId, ids.changed))
    expect(row!.promptVersion).toBe(insightPromptVersion)
  })

  it('flags an insight that contradicts the CVSS vector, and the verdict stays unsure', async () => {
    const { client } = fakeClient({ ...answer, attack_path: 'local', local_only: true, requires_feature: [] })
    const insight = await ensureInsight(ids.conflict, { client })
    expect(insight).toMatchObject({ conflict: true })
    const [cve] = await db.select().from(schema.cves).where(eq(schema.cves.id, ids.conflict))
    const verdict = computeVerdict({ cve: toMatchable(cve!), insight: { fields: insight!.fields, conflict: insight!.conflict }, profile: { untrusted_shell_access: false } })
    expect(verdict).toMatchObject({ verdict: 'unsure', rule: 'insight_conflict' })
  })

  it('stores nothing when the model fails or answers badly, and does not ask again at once', async () => {
    for (const reply of [new Error('503 overloaded'), 'not json']) {
      const { client } = fakeClient(reply)
      expect(await ensureInsight(ids.failing, { client })).toBeNull()
    }
    expect(await getInsight(ids.failing)).toBeNull()
    expect(await db.select().from(schema.cveInsights).where(eq(schema.cveInsights.cveId, ids.failing))).toHaveLength(0)

    const good = fakeClient()
    expect(await ensureInsight(ids.failing, { client: good.client })).toBeNull()
    expect(good.create).not.toHaveBeenCalled()
  })

  it('makes no call once the daily cap is used up', async () => {
    vi.stubEnv('NUXT_AI_INSIGHT_DAILY_CAP', '0')
    const { client, create } = fakeClient()
    expect(await ensureInsight(ids.capped, { client })).toBeNull()
    expect(create).not.toHaveBeenCalled()
    expect(await getInsight(ids.capped)).toBeNull()
  })

  it('lists what needs an insight: recent KEV and recently alerted, published, stale or missing', async () => {
    const mine = new Set(Object.values(ids))
    const listed = async () => (await insightCandidates(500, [])).map(r => r.id).filter(id => mine.has(id))
    const candidates = await listed()
    expect(candidates).toContain(ids.kev)
    expect(candidates).toContain(ids.alerted)
    // Ruled out: a KEV entry from years ago, a rejected record and one nothing has matched.
    for (const excluded of [ids.oldKev, ids.rejected, ids.quiet]) expect(candidates).not.toContain(excluded)
    // KEV entries come before the rest.
    expect(candidates.indexOf(ids.kev)).toBeLessThan(candidates.indexOf(ids.alerted))
    expect((await insightCandidates(500, [ids.kev])).map(r => r.id)).not.toContain(ids.kev)
  })

  it('drops a CVE from the candidates once its insight fits, and brings it back when the text changes', async () => {
    const { client } = fakeClient()
    const mine = (rows: { id: string }[]) => rows.map(r => r.id).includes(ids.alerted)
    expect(mine(await insightCandidates(500, []))).toBe(true)
    await ensureInsight(ids.alerted, { client })
    // The SQL hash has to equal the JavaScript one, or every CVE would be listed again.
    expect(mine(await insightCandidates(500, []))).toBe(false)

    await db.update(schema.cves).set({ title: `Retitled ${tag}` }).where(eq(schema.cves.id, ids.alerted))
    expect(mine(await insightCandidates(500, []))).toBe(true)
    await ensureInsight(ids.alerted, { client })
    expect(mine(await insightCandidates(500, []))).toBe(false)

    await db.update(schema.cveInsights).set({ promptVersion: insightPromptVersion + 1 }).where(eq(schema.cveInsights.cveId, ids.alerted))
    expect(mine(await insightCandidates(500, []))).toBe(true)
  })

  it('deletes the insight with the CVE', async () => {
    await db.delete(schema.cves).where(eq(schema.cves.id, ids.plain))
    expect(await getInsight(ids.plain)).toBeNull()
    const rows = await db.select().from(schema.cveInsights).where(eq(schema.cveInsights.cveId, ids.plain))
    expect(rows).toHaveLength(0)
  })
})
