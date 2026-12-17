import { describe, expect, it } from 'vitest'
import { alertOutcome, aiTriageInfo, decideTriage, feedbackValues, holdsAlerts, planNewAlert, triageExpired, triageStatuses, triageTimeoutMinutes } from '../../shared/triage'
import { aiTriageModes } from '../../shared/types'
import type { AiTriage, MatchableCve } from '../../shared/types'
import { cvssColumns } from '../../shared/cvss'
import { computeVerdict, verdictRuleInfo, verdictRuleIds, verdictView } from '../../shared/verdict'
import { triageConfig, verdictColumns } from '../../server/utils/triage'
import type { VerdictInsight } from '../../shared/verdict'

const cve = (over: Partial<MatchableCve> = {}): MatchableCve => ({
  id: 'CVE-2026-0001', title: null, description: '', haystack: '', affected: [], cpes: [], packages: [], references: [],
  cvssScore: 7.5, severity: 'HIGH', vector: cvssColumns('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), epss: null, kevAddedAt: null, ...over,
})

const localOnly: VerdictInsight = {
  fields: { summary: 'Local.', attack_path: 'local', local_only: true, requires_auth: null, requires_admin: null, requires_user_interaction: null, requires_non_default_config: null, requires_feature: [], component: '' },
  conflict: false,
}

// A verdict that the profile rules out, one that it cannot judge, and one that always sends.
const notRelevant = () => computeVerdict({ cve: cve({ vector: cvssColumns('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H') }), insight: localOnly, profile: { untrusted_shell_access: false } })
const unsure = () => computeVerdict({ cve: cve(), insight: null, profile: {} })
const kev = () => computeVerdict({ cve: cve({ kevAddedAt: '2026-12-01' }), insight: null, profile: {} })

describe('decideTriage', () => {
  it('only ever changes the fate of a verdict of not relevant', () => {
    for (const mode of aiTriageModes) {
      for (const verdict of ['relevant', 'unsure', null] as const) {
        expect(decideTriage(mode, verdict), `${mode} ${verdict}`).toBe('deliver')
      }
    }
  })

  it('label and off keep a not relevant alert going out', () => {
    expect(decideTriage('off', 'not_relevant')).toBe('deliver')
    expect(decideTriage('label', 'not_relevant')).toBe('deliver')
  })

  it('downgrade moves it to the digest and suppress keeps it in the history only', () => {
    expect(decideTriage('downgrade', 'not_relevant')).toBe('digest')
    expect(decideTriage('suppress', 'not_relevant')).toBe('record')
  })

  it('agrees with the verdict rules end to end', () => {
    expect(notRelevant().verdict).toBe('not_relevant')
    expect(decideTriage('suppress', notRelevant().verdict)).toBe('record')
    expect(decideTriage('suppress', unsure().verdict)).toBe('deliver')
    expect(decideTriage('suppress', kev().verdict)).toBe('deliver')
  })
})

describe('planNewAlert', () => {
  const plan = (mode: AiTriage, verdict = unsure(), hasInsight = false, aiAvailable = true) => planNewAlert({ mode, verdict, hasInsight, aiAvailable })

  it('does nothing with a watch that has the check off', () => {
    expect(plan('off')).toEqual({ status: 'none', action: 'deliver' })
    expect(plan('off', notRelevant(), true)).toEqual({ status: 'none', action: 'deliver' })
  })

  it('label sends at once and still waits for the insight to fill the verdict in', () => {
    expect(plan('label')).toEqual({ status: 'pending', action: 'deliver' })
  })

  it('downgrade and suppress hold an alert while the insight may still come', () => {
    expect(plan('downgrade')).toEqual({ status: 'pending', action: 'hold' })
    expect(plan('suppress')).toEqual({ status: 'pending', action: 'hold' })
  })

  it('never holds for a model that is off: that is a final unsure, delivered', () => {
    expect(plan('suppress', unsure(), false, false)).toEqual({ status: 'done', action: 'deliver' })
    expect(plan('downgrade', unsure(), false, false)).toEqual({ status: 'done', action: 'deliver' })
  })

  it('never holds an alert the always-deliver rules already settle', () => {
    expect(plan('suppress', kev())).toEqual({ status: 'done', action: 'deliver' })
  })

  it('uses a stored insight at once', () => {
    expect(plan('suppress', notRelevant(), true)).toEqual({ status: 'done', action: 'record' })
    expect(plan('downgrade', notRelevant(), true)).toEqual({ status: 'done', action: 'digest' })
    expect(plan('label', notRelevant(), true)).toEqual({ status: 'done', action: 'deliver' })
    expect(plan('suppress', unsure(), true)).toEqual({ status: 'done', action: 'deliver' })
  })
})

describe('holdsAlerts', () => {
  it('is true for downgrade and suppress only', () => {
    expect(aiTriageModes.filter(holdsAlerts)).toEqual(['downgrade', 'suppress'])
  })
})

describe('triageExpired', () => {
  const created = new Date('2026-12-17T10:00:00Z')
  it('turns true at the timeout, not before', () => {
    expect(triageExpired(created, new Date(created.getTime() + (triageTimeoutMinutes * 60_000 - 1)))).toBe(false)
    expect(triageExpired(created, new Date(created.getTime() + triageTimeoutMinutes * 60_000))).toBe(true)
    expect(triageTimeoutMinutes).toBe(10)
  })
})

describe('alertOutcome', () => {
  const base = { triageStatus: 'done' as const, digest: false, digestSentAt: null, deliveries: 0 }

  it('is sent as soon as there is a delivery', () => {
    expect(alertOutcome({ ...base, deliveries: 2 })).toBe('sent')
    expect(alertOutcome({ ...base, triageStatus: 'pending', deliveries: 1 })).toBe('sent')
  })

  it('is checking while held, digest while waiting for the digest, then digest_sent', () => {
    expect(alertOutcome({ ...base, triageStatus: 'pending' })).toBe('checking')
    expect(alertOutcome({ ...base, digest: true })).toBe('digest')
    expect(alertOutcome({ ...base, digest: true, digestSentAt: new Date() })).toBe('digest_sent')
  })

  it('is not sent for a suppressed alert and for one that no route accepted', () => {
    expect(alertOutcome(base)).toBe('not_sent')
    expect(alertOutcome({ ...base, triageStatus: 'none' })).toBe('not_sent')
  })
})

describe('the names the pipeline stores', () => {
  it('keeps the statuses and feedback values the database enums use', () => {
    expect([...triageStatuses]).toEqual(['none', 'pending', 'done', 'timed_out'])
    expect([...feedbackValues]).toEqual(['correct', 'wrong'])
  })

  it('describes every mode for an agent', () => {
    expect(Object.keys(aiTriageInfo).sort()).toEqual([...aiTriageModes].sort())
    for (const text of Object.values(aiTriageInfo)) expect(text.length).toBeGreaterThan(20)
  })

  it('has a description, a verdict and facts for every verdict rule', () => {
    expect(Object.keys(verdictRuleInfo).sort()).toEqual([...verdictRuleIds].sort())
    for (const rule of verdictRuleIds) expect(verdictRuleInfo[rule].description.length, rule).toBeGreaterThan(10)
  })

  it('shows a verdict as value, rule, reason and facts without the localisation parts', () => {
    const view = verdictView(notRelevant())
    expect(Object.keys(view).sort()).toEqual(['facts', 'reason', 'rule', 'value'])
    expect(view.value).toBe('not_relevant')
    expect(view.facts).toEqual(['untrusted_shell_access'])
  })
})

describe('triageConfig', () => {
  it('defaults to 20 model calls a run and keeps a set value inside 0 to 200', () => {
    expect(triageConfig({})).toMatchObject({ runCap: 20 })
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: '5' }).runCap).toBe(5)
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: '5000' }).runCap).toBe(200)
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: '-3' }).runCap).toBe(0)
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: '0' }).runCap).toBe(0)
  })

  it('reads text that is not a number as the default', () => {
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: 'many' }).runCap).toBe(20)
    expect(triageConfig({ NUXT_AI_TRIAGE_RUN_CAP: '' }).runCap).toBe(20)
  })

  it('stops starting new calls after 45 seconds, well inside the one-minute schedule', () => {
    expect(triageConfig({}).budgetMs).toBe(45_000)
  })
})

describe('verdictColumns', () => {
  it('writes every verdict column from one result, and nothing for no verdict', () => {
    expect(verdictColumns(null)).toEqual({})
    const columns = verdictColumns(notRelevant())
    expect(columns).toMatchObject({
      verdict: 'not_relevant',
      verdictRule: 'local_only',
      verdictFacts: ['untrusted_shell_access'],
      verdictReasonKey: 'verdict.reason.local_only',
      verdictReasonParams: {},
    })
    expect(columns.verdictReason).toContain('local access')
  })
})
