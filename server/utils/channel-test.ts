import { and, eq } from 'drizzle-orm'
import { sampleTemplateItem } from '../../shared/template'
import { ownedChannel, ownedWatch } from './auth'
import type { AlertItem } from './channels'
import { useDb, schema } from './db'
import { sendToChannelRow } from './dispatch'

// A test message to one of the team's channels: a fixed sample CVE, rendered with the
// text the caller is checking. Nothing here reads a real CVE or creates an alert, and the
// send counts toward the channel's health like a real one (a broken URL shows up).
//
// Which text: the `template` given (an unsaved draft), else the watch's own text for this
// channel, else the channel's default, else the built-in body. Null or blank in `template`
// means "the stored text", not "no text".

function siteUrl(): string {
  return (process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000').replace(/\/$/, '')
}

function sampleAlert(watchName: string, template: string | null): AlertItem {
  return {
    ...sampleTemplateItem,
    kind: 'kev',
    title: `Test alert from CVEWatch: ${sampleTemplateItem.title}`,
    url: `${siteUrl()}/app/channels`,
    kevDueDate: null,
    ransomware: null,
    cveIds: [],
    watchName,
    publishedAt: new Date().toISOString(),
    // The verdict view of a real alert carries its rule and facts too.
    verdict: sampleTemplateItem.verdict ? { value: 'relevant', rule: 'no_rule', reason: sampleTemplateItem.verdict.reason, facts: [] } : null,
    insight: null,
    template,
  }
}

export interface TestMessage {
  channelId: string
  // A watch of the team, by id, whose text for this channel is used when no template is given.
  watchId?: string
  template?: string | null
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
  const result = await sendToChannelRow(channel, [sampleAlert(watchName, template)])
  return { ok: result.ok, error: result.ok ? null : (result.error ?? 'unknown error'), usedTemplate: template !== null }
}
