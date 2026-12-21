import { and, eq } from 'drizzle-orm'
import { checkinSamples } from '../../shared/checkin'
import type { CheckinSampleId } from '../../shared/checkin'
import { templateSamples } from '../../shared/template'
import type { TemplateSampleId } from '../../shared/template'
import type { VerdictValue } from '../../shared/verdict'
import { ownedChannel, ownedWatch } from './auth'
import type { AlertItem } from './channels'
import { useDb, schema } from './db'
import { checkinData, sendCheckinToChannelRow, sendToChannelRow } from './dispatch'

// A test message to one of the team's channels: a fixed sample alert, rendered with the
// text the caller is checking. Nothing here reads a real CVE or creates an alert, and the
// send counts toward the channel's health like a real one (a broken URL shows up).
//
// Which text: the `template` given (an unsaved draft), else the watch's own text for this
// channel, else the channel's default, else the built-in body. Null or blank in `template`
// means "the stored text", not "no text".
//
// Which alert: `sample` picks one of `templateSamples` (a critical KEV entry by default, a
// plain high-severity CVE or a release), so the sections that are off for one can be seen
// on another.

function siteUrl(): string {
  return (process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000').replace(/\/$/, '')
}

// The rule a real verdict of that kind would carry.
const sampleRules: Record<TemplateSampleId, string> = { kev: 'no_rule', cve: 'no_insight', release: 'no_rule' }

function sampleAlert(sample: TemplateSampleId, watchName: string, template: string | null): AlertItem {
  const item = templateSamples[sample]
  return {
    ...item,
    title: `Test alert from CVEWatch: ${item.title}`,
    url: `${siteUrl()}/app/channels`,
    kevDueDate: null,
    ransomware: null,
    cveIds: sample === 'release' ? ['CVE-2026-12345'] : [],
    watchName,
    // The verdict view of a real alert carries its rule and facts too.
    verdict: item.verdict ? { value: item.verdict.value as VerdictValue, rule: sampleRules[sample], reason: item.verdict.reason, facts: [] } : null,
    insight: null,
    template,
  }
}

export interface TestMessage {
  channelId: string
  // A watch of the team, by id, whose text for this channel is used when no template is given.
  watchId?: string
  template?: string | null
  sample?: TemplateSampleId
}

export async function sendTestMessage(teamId: string, input: TestMessage) {
  const channel = await ownedChannel(teamId, input.channelId)
  let watchName = 'Test'
  let stored: string | null = channel.template
  if (input.watchId !== undefined) {
    const watch = await ownedWatch(teamId, input.watchId)
    watchName = watch.name
    const [link] = await useDb().select({ template: schema.watchChannels.template }).from(schema.watchChannels)
      .where(and(eq(schema.watchChannels.watchId, watch.id), eq(schema.watchChannels.channelId, channel.id)))
    stored = link?.template ?? channel.template
  }
  const template = input.template?.trim() || stored
  const result = await sendToChannelRow(channel, [sampleAlert(input.sample ?? 'kev', watchName, template)])
  return { ok: result.ok, error: result.ok ? null : (result.error ?? 'unknown error'), usedTemplate: template !== null }
}

// A test check-in: the given text (the channel's stored one when blank) on a sample week,
// or on the channel's real last seven days when no sample is named.
export async function sendTestCheckin(teamId: string, input: { channelId: string, template?: string | null, sample?: CheckinSampleId }) {
  const channel = await ownedChannel(teamId, input.channelId)
  const data = input.sample ? { ...checkinSamples[input.sample], channel: channel.name, url: `${siteUrl()}/app` } : await checkinData(channel)
  const result = await sendCheckinToChannelRow(channel, data, input.template?.trim() || null)
  return { ok: result.ok, error: result.ok ? null : (result.error ?? 'unknown error') }
}
