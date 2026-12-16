import { renderTemplate } from '../../shared/template'
import type { TemplateEscaping } from '../../shared/template'
import type { ChannelType } from '../../shared/types'
import { hmacSha256 } from './crypto'
import { assertPublicHttpsUrl, safePostJson } from './safe-http'

export interface ChannelSecret {
  url?: string
  signingSecret?: string
  chatId?: string
}

export interface AlertItem {
  kind: 'cve' | 'kev' | 'release'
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
  // The route's message template for this channel (shared/template.ts), set when the
  // delivery is built. Each channel type renders and escapes it itself.
  template?: string | null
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

function headline(item: AlertItem): string {
  if (item.kind === 'release') return `New release ${item.id}`
  const prefix = item.kind === 'kev' ? 'Actively exploited (CISA KEV)' : 'New CVE'
  const score = item.score !== null ? ` - CVSS ${item.score.toFixed(1)}${item.severity ? ` ${item.severity.toLowerCase()}` : ''}` : ' - not scored yet'
  return `${prefix}: ${item.id}${score}`
}

function facts(item: AlertItem): [string, string][] {
  const out: [string, string][] = []
  if (item.products.length) out.push(['Affects', item.products.slice(0, 4).join(', ')])
  if (item.kevAddedAt) out.push(['CISA KEV', `added ${item.kevAddedAt}${item.kevDueDate ? `, due ${item.kevDueDate}` : ''}${item.ransomware ? ', used in ransomware' : ''}`])
  if (item.epss !== null) out.push(['EPSS', `${(item.epss * 100).toFixed(1)}%`])
  if (item.cveIds.length) out.push(['CVEs', item.cveIds.slice(0, 10).join(', ')])
  out.push(['Watch', `${item.watchName} (${item.matchedBy})`])
  return out
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 3).trimEnd()}...` : text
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
const slackEscaping: TemplateEscaping = { value: escapeSlack, literal: escapeSlack }
const telegramEscaping: TemplateEscaping = { value: escapeHtml, literal: escapeHtml }
const markdownEscaping: TemplateEscaping = { value: escapeMarkdown, literal: text => text }

// Longest template text per alert, in characters after escaping, sized to each service's
// message limit with room for the headline.
const bodyLimit = { slack: 2000, discord: 1500, teams: 1500, telegram: 600, webhook: 1000 } as const

// The template's text for one alert, or null to use the built-in body.
function templateBody(item: AlertItem, escaping: TemplateEscaping, max: number): string | null {
  if (!item.template) return null
  return renderTemplate(item.template, item, escaping, max).trim() || null
}

export function formatSlack(items: AlertItem[], intro?: string) {
  const blocks: unknown[] = []
  if (intro) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*${escapeSlack(intro)}*` } })
  for (const item of items.slice(0, 15)) {
    const body = templateBody(item, slackEscaping, bodyLimit.slack)
    const lines = [
      `*<${item.url}|${escapeSlack(headline(item))}>*`,
      ...(body !== null
        ? [body]
        : [escapeSlack(truncate(item.title || item.summary, 280)), ...facts(item).map(([k, v]) => `${k}: ${escapeSlack(v)}`)]),
    ]
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: truncate(lines.join('\n'), 2900) } })
  }
  if (items.length > 15) blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `and ${items.length - 15} more` }] })
  return { text: intro ?? headline(items[0]!), blocks }
}

export function formatDiscord(items: AlertItem[], intro?: string) {
  return {
    content: intro ? truncate(intro, 1900) : undefined,
    allowed_mentions: { parse: [] },
    embeds: items.slice(0, 10).map((item) => {
      const body = templateBody(item, markdownEscaping, bodyLimit.discord)
      return {
        title: truncate(headline(item), 250),
        url: item.url,
        description: body ?? truncate(item.title || item.summary, 1500),
        color: severityColor[item.severity ?? ''] ?? 0x5A5F66,
        fields: body === null ? facts(item).map(([name, value]) => ({ name, value: truncate(value, 1000), inline: false })) : undefined,
        timestamp: item.publishedAt ?? undefined,
      }
    }),
  }
}

export function formatTeams(items: AlertItem[], intro?: string) {
  const body: unknown[] = []
  if (intro) body.push({ type: 'TextBlock', text: intro, weight: 'Bolder', size: 'Medium', wrap: true })
  for (const item of items.slice(0, 15)) {
    const text = templateBody(item, markdownEscaping, bodyLimit.teams)
    body.push({ type: 'TextBlock', text: `[${headline(item)}](${item.url})`, weight: 'Bolder', wrap: true, separator: true })
    if (text !== null) {
      // Teams treats a single newline as a space, a blank line as a break.
      body.push({ type: 'TextBlock', text: text.replace(/\r?\n/g, '\n\n'), wrap: true })
    }
    else {
      body.push(
        { type: 'TextBlock', text: truncate(item.title || item.summary, 400), wrap: true },
        { type: 'FactSet', facts: facts(item).map(([title, value]) => ({ title, value })) },
      )
    }
  }
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body },
    }],
  }
}

const telegramMax = 4000

export function formatTelegram(items: AlertItem[], intro?: string): string {
  const parts: string[] = []
  if (intro) parts.push(`<b>${escapeHtml(intro)}</b>`)
  let length = parts.join('').length
  let fitted = 0
  for (const item of items.slice(0, 10)) {
    const body = templateBody(item, telegramEscaping, bodyLimit.telegram)
    const part = [
      `<b><a href="${escapeHtml(item.url)}">${escapeHtml(headline(item))}</a></b>`,
      ...(body !== null
        ? [body]
        : [escapeHtml(truncate(item.title || item.summary, 300)), ...facts(item).map(([k, v]) => `${escapeHtml(k)}: ${escapeHtml(v)}`)]),
    ].join('\n')
    // Whole alerts only: cutting the text could end inside a tag or an entity, and Telegram rejects the message.
    // The margin keeps room for the "and N more" line.
    if (fitted > 0 && length + part.length + 2 > telegramMax - 40) break
    parts.push(part)
    length += part.length + 2
    fitted++
  }
  if (items.length > fitted) parts.push(`and ${items.length - fitted} more`)
  return parts.join('\n\n')
}

// The payload stays complete; a route's template only adds a `text` field to each item.
export function formatWebhook(items: AlertItem[], intro?: string) {
  const payloadItems = items.map(({ template, ...item }) => {
    const text = template ? renderTemplate(template, item, undefined, bodyLimit.webhook).trim() : ''
    return text ? { ...item, text } : item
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

function classify(status: number, body: string, permanentStatuses: number[]): SendResult {
  if (status >= 200 && status < 300) return { ok: true, permanent: false }
  return {
    ok: false,
    permanent: permanentStatuses.includes(status),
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
        return classify(res.status, res.body, [403, 404, 410])
      }
      case 'discord': {
        const res = await safePostJson(secret.url!, formatDiscord(items, options.intro))
        return classify(res.status, res.body, [401, 403, 404])
      }
      case 'teams': {
        const res = await safePostJson(secret.url!, formatTeams(items, options.intro))
        return classify(res.status, res.body, [404, 410])
      }
      case 'webhook': {
        const body = JSON.stringify(formatWebhook(items, options.intro))
        const res = await safePostJson(secret.url!, body, webhookHeaders(secret.signingSecret, body))
        return classify(res.status, res.body, [404, 410])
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
