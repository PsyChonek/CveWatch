import { eventHeadlines } from '../../shared/alert-event'
import { renderCheckin, tidyCheckin } from '../../shared/checkin'
import type { CheckinData } from '../../shared/checkin'
import type { AlertEvent } from '../../shared/alert-event'
import type { VerdictValue } from '../../shared/conditions'
import type { InsightView } from '../../shared/insight'
import { renderTemplate } from '../../shared/template'
import type { TemplateEscaping } from '../../shared/template'
import type { ChannelType } from '../../shared/types'
import type { VerdictView } from '../../shared/verdict'
import { hmacSha256 } from './crypto'
import { assertPublicHttpsUrl, safePostJson } from './safe-http'

export interface ChannelSecret {
  url?: string
  signingSecret?: string
  chatId?: string
}

// The watch's verdict on a CVE, as it is shown to people and sent to webhooks. Only
// present for a watch whose relevance check is on.
export type AlertVerdict = VerdictView

// One watch of an alert that several watches raised (groupAlertItems).
export interface GroupedWatch {
  name: string
  matchedBy: string
  verdict: AlertVerdict | null
}

export interface AlertItem {
  kind: 'cve' | 'kev' | 'release'
  // Why it arrives now; the headline starts with it.
  event: AlertEvent
  id: string
  title: string
  url: string
  summary: string
  severity: string | null
  score: number | null
  epss: number | null
  kevAddedAt: string | null
  kevDueDate: string | null
  ransomware: boolean | null
  products: string[]
  cveIds: string[]
  watchName: string
  matchedBy: string
  publishedAt: string | null
  // Set for a watch whose relevance check is on, once there is something to say.
  verdict?: AlertVerdict | null
  insight?: InsightView | null
  // The route's message template for this channel (shared/template.ts), set when the
  // delivery is built. Each channel type renders and escapes it itself.
  template?: string | null
  // Set when the item stands for the alerts of several watches (groupAlertItems).
  watches?: GroupedWatch[]
}

export interface SendResult {
  ok: boolean
  // True when retrying cannot help (webhook deleted, bot removed from chat).
  permanent: boolean
  error?: string
}

const discordHosts = new Set(['discord.com', 'discordapp.com', 'ptb.discord.com', 'canary.discord.com'])
const teamsHostSuffixes = ['.logic.azure.com', '.api.powerplatform.com', '.webhook.office.com']

export function validateChannelUrl(type: ChannelType, raw: string): URL {
  const url = assertPublicHttpsUrl(raw.trim())
  const host = url.hostname.toLowerCase()
  if (type === 'slack' && !(host === 'hooks.slack.com' && /^\/(services|triggers|workflows)\//.test(url.pathname))) {
    throw new Error('Use a Slack incoming webhook URL (https://hooks.slack.com/services/...)')
  }
  if (type === 'discord' && !(discordHosts.has(host) && /^\/api\/webhooks\/\d+\/[\w-]+/.test(url.pathname))) {
    throw new Error('Use a Discord webhook URL (https://discord.com/api/webhooks/...)')
  }
  if (type === 'teams' && !teamsHostSuffixes.some(s => host.endsWith(s))) {
    throw new Error('Use a Teams Workflows webhook URL (...logic.azure.com or ...api.powerplatform.com)')
  }
  return url
}

export function channelHint(type: ChannelType, secret: ChannelSecret): string {
  if (type === 'telegram') return `chat ${String(secret.chatId ?? '').slice(-4).padStart(4, '*')}`
  if (!secret.url) return ''
  const url = new URL(secret.url)
  return `${url.hostname}/...${url.pathname.slice(-4)}`
}

const severityColor: Record<string, number> = {
  CRITICAL: 0xB3261E,
  HIGH: 0xC2581B,
  MEDIUM: 0xA77B0E,
  LOW: 0x4B6B3C,
}

// Upstream text is untrusted and unbounded: a CVE title, a product name or a release tag
// can be any length. Every such piece is cut to a fixed size before it is escaped, and
// each formatter below checks the finished message against its service's limit. Slack,
// Discord, Teams and Telegram answer 400 to an oversized message, and repeated failures
// count toward disabling the channel, so one huge record must never be able to cause that.
function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 3).trimEnd()}...` : text
}

// A link target that is short and cannot break out of the markup it is written into: a
// quote ends a Telegram attribute, `>` or `|` ends a Slack link, and a `)` ends a markdown
// link, so those are refused or percent-encoded. Otherwise no link.
function linkUrl(url: string): string | null {
  if (!/^https?:\/\/[^\s<>|"\\]+$/.test(url)) return null
  const encoded = url.replace(/[()[\]]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
  return encoded.length <= 300 ? encoded : null
}

function headline(item: AlertItem): string {
  const id = truncate(item.id, 100)
  if (item.kind === 'release') return `${eventHeadlines.release} ${id}`
  const score = item.score !== null ? ` - CVSS ${item.score.toFixed(1)}${item.severity ? ` ${item.severity.toLowerCase()}` : ''}` : ' - not scored yet'
  return `${eventHeadlines[item.event]}: ${id}${score}`
}

const verdictWords: Record<VerdictValue, string> = { relevant: 'Relevant', unsure: 'Unsure', not_relevant: 'Not relevant' }

const sameVerdict = (a: AlertVerdict | null | undefined, b: AlertVerdict | null | undefined) => (a?.value ?? null) === (b?.value ?? null) && (a?.reason ?? '') === (b?.reason ?? '')

function facts(item: AlertItem): [string, string][] {
  const out: [string, string][] = []
  if (item.products.length) out.push(['Affects', item.products.slice(0, 4).map(p => truncate(p, 100)).join(', ')])
  // Anything but a new CVE may be days or weeks old; the date says so.
  if (item.kind !== 'release' && item.event !== 'new' && item.publishedAt) out.push(['Published', item.publishedAt.slice(0, 10)])
  if (item.kevAddedAt) out.push(['CISA KEV', `added ${item.kevAddedAt}${item.kevDueDate ? `, due ${item.kevDueDate}` : ''}${item.ransomware ? ', used in ransomware' : ''}`])
  if (item.epss !== null) out.push(['EPSS', `${(item.epss * 100).toFixed(1)}%`])
  if (item.cveIds.length) out.push(['CVEs', item.cveIds.slice(0, 10).map(id => truncate(id, 40)).join(', ')])
  const watches = item.watches && item.watches.length > 1 ? item.watches : null
  // Watches can judge one CVE differently; then each says its own word.
  const oneVerdict = !watches || watches.every(w => sameVerdict(w.verdict, item.verdict))
  if (item.verdict && oneVerdict) out.push(['Relevance', truncate(`${verdictWords[item.verdict.value]}${item.verdict.reason ? `: ${item.verdict.reason}` : ''}`, 300)])
  if (watches) {
    const shown = watches.slice(0, groupedWatchesShown).map(w => truncate(`${w.name} (${w.matchedBy}${!oneVerdict && w.verdict ? `, ${verdictWords[w.verdict.value].toLowerCase()}` : ''})`, 120))
    const more = watches.length > groupedWatchesShown ? `; and ${watches.length - groupedWatchesShown} more` : ''
    out.push(['Watches', `${shown.join('; ')}${more}`])
  }
  else {
    out.push(['Watch', truncate(`${item.watchName} (${item.matchedBy})`, 300)])
  }
  return out
}

const groupedWatchesShown = 4
const verdictRank: Record<VerdictValue, number> = { relevant: 2, unsure: 1, not_relevant: 0 }

// Alerts of several watches about the same CVE (or release) and the same event become one
// item, so a channel that several watches share gets one message per CVE instead of one
// per watch. Each entry keeps its `ref` (the delivery ids), in the order the items came.
//
// The item carries the strongest verdict (a CVE that is relevant to one watch is relevant
// here), `{{watch}}` and `{{matchedBy}}` list every watch, and `watches` keeps each one for
// the built-in body. A template applies when all the watches use the same one for this
// channel; when they differ, none of them speaks for the others, so `fallback` (the
// channel's default text, else the built-in body) is used.
export function groupAlertItems<T>(entries: { item: AlertItem, ref: T }[], fallback: string | null): { item: AlertItem, refs: T[] }[] {
  const groups = new Map<string, { item: AlertItem, ref: T }[]>()
  for (const entry of entries) {
    const key = `${entry.item.kind}|${entry.item.event}|${entry.item.id}`
    const list = groups.get(key) ?? []
    list.push(entry)
    groups.set(key, list)
  }
  return [...groups.values()].map((list) => {
    const refs = list.map(e => e.ref)
    if (list.length === 1) return { item: list[0]!.item, refs }
    const items = list.map(e => e.item)
    const watches: GroupedWatch[] = items.map(i => ({ name: i.watchName, matchedBy: i.matchedBy, verdict: i.verdict ?? null }))
    const strongest = items.reduce<AlertVerdict | null>((best, i) => (i.verdict && (!best || verdictRank[i.verdict.value] > verdictRank[best.value]) ? i.verdict : best), null)
    const template = items.every(i => (i.template ?? null) === (items[0]!.template ?? null)) ? items[0]!.template ?? null : fallback
    return {
      refs,
      item: {
        ...items[0]!,
        watchName: truncate(watches.map(w => w.name).join(', '), 300),
        matchedBy: truncate(watches.map(w => `${w.name}: ${w.matchedBy}`).join('; '), 500),
        verdict: strongest,
        insight: items.find(i => i.insight)?.insight ?? null,
        template,
        watches,
      },
    }
  })
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function escapeSlack(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

// Discord and Teams read markdown. Backslashes stop a CVE title from turning into a link
// or bold text; the template's own text keeps its markdown.
function escapeMarkdown(text: string): string {
  return text.replace(/[\\*_~`|>[\]]/g, '\\$&')
}

// Template escaping per channel. Slack and Telegram also escape the template's own text:
// stray markup there is misread by Slack and rejected by Telegram (HTTP 400 is permanent).
// So a template cannot write link markup itself; `{{link}}` gives the CVE id linked to its
// page in each channel's syntax, or the bare id when the URL is not safe to link.
const linkText = (text: string) => truncate(text, 100)
const slackEscaping: TemplateEscaping = {
  value: escapeSlack,
  literal: escapeSlack,
  link: (url, text) => {
    const link = linkUrl(url)
    return link ? `<${link}|${escapeSlack(linkText(text))}>` : escapeSlack(linkText(text))
  },
}
const telegramEscaping: TemplateEscaping = {
  value: escapeHtml,
  literal: escapeHtml,
  link: (url, text) => {
    const link = linkUrl(url)
    return link ? `<a href="${escapeHtml(link)}">${escapeHtml(linkText(text))}</a>` : escapeHtml(linkText(text))
  },
}
const markdownEscaping: TemplateEscaping = {
  value: escapeMarkdown,
  literal: text => text,
  link: (url, text) => {
    const link = linkUrl(url)
    return link ? `[${escapeMarkdown(linkText(text))}](${link})` : escapeMarkdown(linkText(text))
  },
}

// Longest template text per alert, in characters after escaping, sized to each service's
// message limit with room for the headline.
const bodyLimit = { slack: 1500, discord: 1500, teams: 1500, telegram: 600, webhook: 1000 } as const

// The template's text for one alert, or null to use the built-in body.
function templateBody(item: AlertItem, escaping: TemplateEscaping, max: number): string | null {
  if (!item.template) return null
  return renderTemplate(item.template, item, escaping, max).trim() || null
}

// Slack allows 3000 characters in a section. Whole lines only, so a cut never lands inside
// an escape like `&amp;`; the first line (the headline) always stays.
const slackSectionMax = 2900

function fitLines(lines: string[], max: number): string {
  const kept: string[] = []
  let length = 0
  for (const line of lines) {
    const next = length + line.length + (kept.length ? 1 : 0)
    if (kept.length && next > max) continue
    kept.push(line)
    length = next
  }
  return kept.join('\n')
}

export function formatSlack(items: AlertItem[], intro?: string) {
  const blocks: unknown[] = []
  const lead = intro ? escapeSlack(truncate(intro, 500)) : null
  if (lead) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*${lead}*` } })
  for (const item of items.slice(0, 15)) {
    const body = templateBody(item, slackEscaping, bodyLimit.slack)
    const link = linkUrl(item.url)
    const title = escapeSlack(headline(item))
    const lines = [
      link ? `*<${link}|${title}>*` : `*${title}*`,
      ...(body !== null
        ? [body]
        : [escapeSlack(truncate(item.title || item.summary, 280)), ...facts(item).map(([k, v]) => `${k}: ${escapeSlack(v)}`)]),
    ]
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: fitLines(lines, slackSectionMax) } })
  }
  if (items.length > 15) blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `and ${items.length - 15} more` }] })
  // The fallback text shown in notifications is mrkdwn too, so it is escaped like the rest.
  return { text: lead ?? escapeSlack(headline(items[0]!)), blocks }
}

// Discord refuses a message whose embeds hold more than 6000 characters together.
const discordEmbedBudget = 5500

export function formatDiscord(items: AlertItem[], intro?: string) {
  const embeds = []
  let size = 0
  for (const item of items.slice(0, 10)) {
    const body = templateBody(item, markdownEscaping, bodyLimit.discord)
    const embed = {
      title: truncate(headline(item), 250),
      // Discord rejects the whole message when an embed url is not a valid link.
      url: linkUrl(item.url) ?? undefined,
      // Cut first, then escape: escaping at most doubles the length.
      description: body ?? escapeMarkdown(truncate(item.title || item.summary, 1000)),
      color: severityColor[item.severity ?? ''] ?? 0x5A5F66,
      fields: body === null ? facts(item).map(([name, value]) => ({ name, value: escapeMarkdown(truncate(value, 500)), inline: false })) : undefined,
      timestamp: item.publishedAt ?? undefined,
    }
    const length = embed.title.length + embed.description.length + (embed.fields ?? []).reduce((n, f) => n + f.name.length + f.value.length, 0)
    if (embeds.length && size + length > discordEmbedBudget) break
    embeds.push(embed)
    size += length
  }
  const hidden = items.length - embeds.length
  const content = [intro ? truncate(intro, 1900) : '', hidden > 0 ? `and ${hidden} more` : ''].filter(Boolean).join('\n')
  return { content: content || undefined, allowed_mentions: { parse: [] }, embeds }
}

// Teams refuses a message of about 28 KB or more.
const teamsCardBudget = 24000

export function formatTeams(items: AlertItem[], intro?: string) {
  const body: unknown[] = []
  if (intro) body.push({ type: 'TextBlock', text: truncate(intro, 500), weight: 'Bolder', size: 'Medium', wrap: true })
  let size = JSON.stringify(body).length
  let shown = 0
  for (const item of items.slice(0, 15)) {
    const text = templateBody(item, markdownEscaping, bodyLimit.teams)
    const link = linkUrl(item.url)
    const title = escapeMarkdown(headline(item))
    const blocks: unknown[] = [
      { type: 'TextBlock', text: link ? `[${title}](${link})` : title, weight: 'Bolder', wrap: true, separator: true },
      ...(text !== null
        // Teams treats a single newline as a space, a blank line as a break.
        ? [{ type: 'TextBlock', text: text.replace(/\r?\n/g, '\n\n'), wrap: true }]
        : [
            { type: 'TextBlock', text: escapeMarkdown(truncate(item.title || item.summary, 400)), wrap: true },
            { type: 'FactSet', facts: facts(item).map(([name, value]) => ({ title: name, value: escapeMarkdown(value) })) },
          ]),
    ]
    const length = JSON.stringify(blocks).length
    if (shown && size + length > teamsCardBudget) break
    body.push(...blocks)
    size += length
    shown++
  }
  if (items.length > shown) body.push({ type: 'TextBlock', text: `and ${items.length - shown} more`, wrap: true, separator: true })
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body },
    }],
  }
}

// Telegram refuses a message over 4096 characters; the margin leaves room for "and N more".
const telegramBudget = 3940

function telegramHeadline(item: AlertItem): string {
  const link = linkUrl(item.url)
  const text = escapeHtml(headline(item))
  return link ? `<b><a href="${escapeHtml(link)}">${text}</a></b>` : `<b>${text}</b>`
}

// Whole alerts only: cutting finished HTML could end inside a tag or an entity. Every piece
// is bounded before escaping, but "&" grows five times, so an alert that does not fit a
// message on its own falls back to its headline, which always does.
export function formatTelegram(items: AlertItem[], intro?: string): string {
  const lead = intro ? `<b>${escapeHtml(truncate(intro, 200))}</b>` : ''
  const parts = lead ? [lead] : []
  let length = lead.length
  let fitted = 0
  for (const item of items.slice(0, 10)) {
    const body = templateBody(item, telegramEscaping, bodyLimit.telegram)
    const full = [
      telegramHeadline(item),
      ...(body !== null
        ? [body]
        : [escapeHtml(truncate(item.title || item.summary, 300)), ...facts(item).map(([k, v]) => `${escapeHtml(k)}: ${escapeHtml(v)}`)]),
    ].join('\n')
    const part = lead.length + full.length + 2 <= telegramBudget ? full : telegramHeadline(item)
    if (length + part.length + 2 > telegramBudget) break
    parts.push(part)
    length += part.length + 2
    fitted++
  }
  if (items.length > fitted) parts.push(`and ${items.length - fitted} more`)
  return parts.join('\n\n')
}

// The payload stays complete; a route's template only adds a `text` field to each item.
// `verdict` and `insight` are always there, null when the watch has the relevance check
// off or nothing is known yet, so a receiver can rely on the keys.
export function formatWebhook(items: AlertItem[], intro?: string) {
  // Webhooks are never grouped; `watches` only exists on a grouped chat item.
  const payloadItems = items.map(({ template, verdict, insight, watches: _watches, ...item }) => {
    const text = template ? renderTemplate(template, { ...item, verdict, insight }, undefined, bodyLimit.webhook).trim() : ''
    const base = { ...item, verdict: verdict ?? null, insight: insight ?? null }
    return text ? { ...base, text } : base
  })
  return { event: intro ? 'digest' : 'alert', message: intro ?? null, items: payloadItems, sentAt: new Date().toISOString() }
}

// Signature headers for generic webhooks (format in docs/webhooks.md). The timestamp is
// signed with the body, so a receiver that rejects old timestamps also rejects replays
// of a captured request: changing the timestamp breaks the signature.
export function webhookHeaders(signingSecret: string | undefined, body: string, now = new Date()): Record<string, string> {
  if (!signingSecret) return {}
  const timestamp = String(Math.floor(now.getTime() / 1000))
  return {
    'x-cvewatch-timestamp': timestamp,
    'x-cvewatch-signature': `sha256=${hmacSha256(signingSecret, `${timestamp}.${body}`)}`,
  }
}

function classify(status: number, body: string, permanent: readonly number[]): SendResult {
  if (status >= 200 && status < 300) return { ok: true, permanent: false }
  return {
    ok: false,
    permanent: permanent.includes(status),
    error: `HTTP ${status}: ${body.slice(0, 200)}`,
  }
}

async function sendTelegram(token: string, chatId: string, text: string): Promise<SendResult> {
  const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text, parse_mode: 'HTML', link_preview_options: { is_disabled: true } }),
    signal: AbortSignal.timeout(10000),
  })
  const body = await res.text()
  return classify(res.status, body, [400, 403])
}

// The weekly check-in, rendered with the channel's own escaping. Limits: Slack 3000 per
// section, Discord 2000 per message, Telegram 4096; the text is cut at whole pieces before
// that (renderTemplate), so an escape never breaks.
const checkinLimit = { slack: 2900, discord: 1900, teams: 4000, telegram: 3900, webhook: 4000 } as const

const checkinEscaping: Record<ChannelType, TemplateEscaping | undefined> = {
  slack: slackEscaping,
  discord: markdownEscaping,
  teams: markdownEscaping,
  telegram: telegramEscaping,
  webhook: undefined,
}

export function formatCheckin(type: ChannelType, template: string, data: CheckinData) {
  const text = tidyCheckin(renderCheckin(template, data, checkinEscaping[type], checkinLimit[type])) || 'CVEWatch weekly check-in'
  switch (type) {
    // Notifications show `text`: the first line, which the styles keep short.
    case 'slack': return { text: text.split('\n')[0]!, blocks: [{ type: 'section', text: { type: 'mrkdwn', text } }] }
    case 'discord': return { content: text, allowed_mentions: { parse: [] } }
    case 'teams': return {
      type: 'message',
      attachments: [{
        contentType: 'application/vnd.microsoft.card.adaptive',
        // Teams treats a single newline as a space, a blank line as a break.
        content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body: [{ type: 'TextBlock', text: text.replace(/\r?\n/g, '\n\n'), wrap: true }] },
      }],
    }
    case 'telegram': return text
    // Same shape as before templates (docs/webhooks.md), with the numbers alongside.
    case 'webhook': return { event: 'digest', message: text, items: [], checkin: data, sentAt: new Date().toISOString() }
  }
}

export async function sendCheckinToChannel(type: ChannelType, secret: ChannelSecret, template: string, data: CheckinData, telegramToken?: string): Promise<SendResult> {
  try {
    const payload = formatCheckin(type, template, data)
    switch (type) {
      case 'telegram':
        if (!telegramToken) return { ok: false, permanent: false, error: 'Telegram bot is not configured' }
        return await sendTelegram(telegramToken, secret.chatId!, payload as string)
      case 'webhook': {
        const body = JSON.stringify(payload)
        const res = await safePostJson(secret.url!, body, webhookHeaders(secret.signingSecret, body))
        return classify(res.status, res.body, permanentStatuses.webhook)
      }
      default: {
        const res = await safePostJson(secret.url!, payload)
        return classify(res.status, res.body, permanentStatuses[type])
      }
    }
  }
  catch (err) {
    return { ok: false, permanent: false, error: err instanceof Error ? err.message : String(err) }
  }
}

const permanentStatuses = { slack: [403, 404, 410], discord: [401, 403, 404], teams: [404, 410], webhook: [404, 410] } as const

export async function sendToChannel(
  type: ChannelType,
  secret: ChannelSecret,
  items: AlertItem[],
  options: { intro?: string, telegramToken?: string } = {},
): Promise<SendResult> {
  try {
    switch (type) {
      case 'slack': {
        const res = await safePostJson(secret.url!, formatSlack(items, options.intro))
        return classify(res.status, res.body, permanentStatuses.slack)
      }
      case 'discord': {
        const res = await safePostJson(secret.url!, formatDiscord(items, options.intro))
        return classify(res.status, res.body, permanentStatuses.discord)
      }
      case 'teams': {
        const res = await safePostJson(secret.url!, formatTeams(items, options.intro))
        return classify(res.status, res.body, permanentStatuses.teams)
      }
      case 'webhook': {
        const body = JSON.stringify(formatWebhook(items, options.intro))
        const res = await safePostJson(secret.url!, body, webhookHeaders(secret.signingSecret, body))
        return classify(res.status, res.body, permanentStatuses.webhook)
      }
      case 'telegram': {
        if (!options.telegramToken) return { ok: false, permanent: false, error: 'Telegram bot is not configured' }
        return await sendTelegram(options.telegramToken, secret.chatId!, formatTelegram(items, options.intro))
      }
    }
  }
  catch (err) {
    return { ok: false, permanent: false, error: err instanceof Error ? err.message : String(err) }
  }
}
