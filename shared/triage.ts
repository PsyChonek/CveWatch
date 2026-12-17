import type { VerdictValue } from './conditions'
import type { AiTriage } from './types'
import type { VerdictResult } from './verdict'

// What the relevance check (shared/verdict.ts) does to an alert, as pure decisions. The
// database work around them is in server/utils/triage.ts. Fail open everywhere: an alert
// with no verdict, or whose check broke or took too long, is delivered like before.

export const triageStatuses = ['none', 'pending', 'done', 'timed_out'] as const
export type TriageStatus = typeof triageStatuses[number]

// What a person says about a verdict: it was right, or it was wrong. Stored as a label
// for a model that may be trained on it later.
export const feedbackValues = ['correct', 'wrong'] as const
export type Feedback = typeof feedbackValues[number]

// An alert that waits for its insight longer than this is delivered without the check.
export const triageTimeoutMinutes = 10

export function triageExpired(createdAt: Date, now: Date = new Date()): boolean {
  return now.getTime() - createdAt.getTime() >= triageTimeoutMinutes * 60_000
}

// deliver  goes out through the watch's channels (an instant watch) or stays in the digest (a daily one)
// digest   waits for the daily digest, with its reason
// record   is kept in the watch history and sent nowhere
export type TriageAction = 'deliver' | 'digest' | 'record'

// Only a verdict of "not relevant" ever changes what happens to an alert, and only in
// downgrade and suppress mode. No verdict (null) is never a reason to hold anything back.
export function decideTriage(mode: AiTriage, verdict: VerdictValue | null): TriageAction {
  if (verdict !== 'not_relevant') return 'deliver'
  if (mode === 'downgrade') return 'digest'
  if (mode === 'suppress') return 'record'
  return 'deliver'
}

// What each mode does, in English, for MCP profile_schema.
export const aiTriageInfo: Record<AiTriage, string> = {
  off: 'No relevance check. Every alert is sent as before and has no verdict.',
  label: 'Every alert is sent at once. The verdict is added to the alert history and to webhook payloads when it is ready.',
  downgrade: 'An alert judged not relevant waits for the daily digest, with the reason. Relevant and unsure ones are sent at once. Alerts are held for the check for up to 10 minutes, then sent.',
  suppress: 'An alert judged not relevant is not sent and only stays in the alert history. Relevant and unsure ones are sent at once. Alerts are held for the check for up to 10 minutes, then sent.',
}

// These modes keep an alert back until its verdict is known. In label mode it goes out at once.
export function holdsAlerts(mode: AiTriage): boolean {
  return mode === 'downgrade' || mode === 'suppress'
}

export interface NewAlertPlan {
  status: Exclude<TriageStatus, 'timed_out'>
  // `hold`: create the alert without deliveries and let the triage task decide.
  action: TriageAction | 'hold'
}

// What to do with an alert at the moment it is created. `hasInsight` says the stored
// insight of the CVE is at hand, `aiAvailable` that one can still be made. Without both
// the verdict is as final as it will get (the always-deliver rules need no insight, and
// "no insight" is itself a verdict), so nothing waits for a model that will not come.
export function planNewAlert(input: { mode: AiTriage, verdict: VerdictResult, hasInsight: boolean, aiAvailable: boolean }): NewAlertPlan {
  const { mode, verdict, hasInsight, aiAvailable } = input
  if (mode === 'off') return { status: 'none', action: 'deliver' }
  if (!hasInsight && verdict.rule === 'no_insight' && aiAvailable) {
    return { status: 'pending', action: holdsAlerts(mode) ? 'hold' : 'deliver' }
  }
  return { status: 'done', action: decideTriage(mode, verdict.verdict) }
}

export type AlertOutcome = 'checking' | 'sent' | 'digest' | 'digest_sent' | 'not_sent'

// Where an alert stands, for the history: derived, never stored, so it cannot drift from
// the deliveries it describes. "Not sent" covers both a suppressed alert and one that no
// channel route accepted; the verdict next to it tells which.
export function alertOutcome(alert: { triageStatus: TriageStatus, digest: boolean, digestSentAt: Date | string | null, deliveries: number }): AlertOutcome {
  if (alert.deliveries > 0) return 'sent'
  if (alert.triageStatus === 'pending') return 'checking'
  if (alert.digest) return alert.digestSentAt ? 'digest_sent' : 'digest'
  return 'not_sent'
}
