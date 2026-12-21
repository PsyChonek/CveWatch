import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js'
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js'
import { z } from 'zod'
import pkg from '../../package.json'
import { hasScope, parseBearer } from '../../shared/api-auth'
import { alertView, channelsToLinks, cveListItem, cveRecordView, cveSearchFromInput, mcpInstructions, mcpToolNames, mcpTools, profileSchemaView, untrustedNotice, watchView } from '../../shared/mcp'
import type { CallClass } from '../../shared/entitlements'
import type { McpArgs, McpToolName } from '../../shared/mcp'
import { defaultFilters } from '../../shared/types'
import { previewInputSchema } from '../../shared/validation'
import { accountUsage } from './account-usage'
import { notFound, requireTeam, unauthorized } from './auth'
import type { TeamContext } from './auth'
import { getCveRecord, searchCves } from './cve-feed'
import { consumeFairUse, deniedFrom } from './fair-use'
import { logger } from './logger'
import { sendTestCheckin, sendTestMessage } from './channel-test'
import { assertSameOrigin } from './same-origin'
import { cachedPreview, deleteWatch, getWatch, listChannels, updateChannel, listWatches, previewCacheKey, previewTriage, teamPreview, upsertWatch, watchAlerts, watchIdOf } from './watch-api'

type H3Event = Parameters<typeof getHeader>[0]

// The MCP endpoint: Streamable HTTP, stateless, bearer token only. A request is one
// JSON-RPC POST; a server and a transport are built for it, bound to the caller, and
// dropped afterwards, so nothing carries over between requests (the transport refuses to
// be reused in stateless mode anyway). Tools are declared in shared/mcp.ts; the handlers
// below are typed against that table.

// nuxt-security caps Content-Length at 64 KB; this covers a chunked body, which has none.
const maxBodyBytes = 64000

type Handlers = { [N in McpToolName]: (auth: TeamContext, args: McpArgs<N>) => Promise<unknown> }

const handlers: Handlers = {
  async search_cves(_auth, args) {
    return cveListPage(await searchCves(cveSearchFromInput(args)))
  },

  async get_cve(_auth, args) {
    const record = await getCveRecord(args.id)
    return record ? cveRecordView(record) : notFound()
  },

  async list_kev(_auth, args) {
    const input = cveSearchFromInput(args)
    return cveListPage(await searchCves({ ...input, kev: '1', sort: input.sort ?? 'kev' }))
  },

  async list_watches({ teamId }) {
    return { watches: (await listWatches(teamId)).map(watchView) }
  },

  async get_watch({ teamId }, args) {
    return watchView(await getWatch(teamId, await watchIdOf(teamId, args)))
  },

  async get_watch_alerts({ teamId }, args) {
    const alerts = await watchAlerts(teamId, await watchIdOf(teamId, args))
    return { notice: untrustedNotice, alerts: alerts.slice(0, args.limit).map(alertView) }
  },

  async list_channels({ teamId }) {
    return { channels: (await listChannels(teamId)).map(channelView) }
  },

  async profile_schema() {
    return profileSchemaView()
  },

  async get_usage(auth) {
    return await accountUsage(auth)
  },

  async preview_watch({ teamId }, args) {
    const { input, options } = previewRequest(args)
    const preview = await teamPreview(teamId, input, options)
    return {
      notice: untrustedNotice,
      days: args.days,
      total: preview.total,
      shown: Math.min(preview.items.length, args.limit),
      cached: preview.cached,
      // Each match is an object so it can carry more per-match fields later.
      matches: preview.items.slice(0, args.limit).map(item => cveListItem(item, 200)),
      triage: preview.triage,
      routing: preview.routing,
      keywords: preview.keywords.length ? preview.keywords : undefined,
    }
  },

  async upsert_watch(auth, args) {
    const { key, channels, ...fields } = args
    const { created, watch } = await upsertWatch(auth, key, { ...fields, ...(channels ? { links: channelsToLinks(channels) } : {}) })
    return { action: created ? 'created' : 'updated', watch: watchView(watch) }
  },

  async send_test_message({ teamId }, args) {
    const watchId = args.id !== undefined || args.key !== undefined ? await watchIdOf(teamId, args) : undefined
    const result = await sendTestMessage(teamId, { channelId: args.channelId, watchId, template: args.template, sample: args.sample })
    return result.ok
      ? { sent: true, usedTemplate: result.usedTemplate }
      : { sent: false, error: result.error }
  },

  async update_channel({ teamId }, args) {
    const { channelId, ...fields } = args
    return { channel: channelView(await updateChannel(teamId, channelId, fields)) }
  },

  async send_test_checkin({ teamId }, args) {
    const result = await sendTestCheckin(teamId, args)
    return result.ok ? { sent: true } : { sent: false, error: result.error }
  },

  async delete_watch({ teamId }, args) {
    const id = await watchIdOf(teamId, args)
    await deleteWatch(teamId, id)
    return { deleted: true, id }
  },
}

// A channel as list_channels and update_channel show it: never its URL or chat id.
function channelView(c: Awaited<ReturnType<typeof listChannels>>[number]) {
  return {
    id: c.id,
    type: c.type,
    name: c.name,
    hint: c.hint,
    heartbeat: c.heartbeat,
    // When the weekly check-in goes out: ISO weekday (1 is Monday), hour, time zone.
    ...(c.heartbeat ? { heartbeatDay: c.heartbeatDay, heartbeatHour: c.heartbeatHour, heartbeatTimeZone: c.heartbeatTimeZone } : {}),
    groupAlerts: c.groupAlerts,
    template: c.template,
    // The weekly check-in text; null is the built-in style.
    checkinTemplate: c.checkinTemplate,
    disabled: c.disabledAt !== null,
    lastSuccessAt: c.lastSuccessAt,
    lastErrorAt: c.lastErrorAt,
    lastError: c.lastError,
  }
}

// The preview body of preview_watch in the shape the shared preview takes.
function previewRequest(args: McpArgs<'preview_watch'>) {
  const input = previewInputSchema.parse({ rules: args.rules, filters: { ...defaultFilters, ...args.filters }, days: args.days })
  const options = { triage: previewTriage({ profile: args.profile, aiTriage: args.aiTriage }), routes: args.channels }
  return { input, options }
}

// The fair-use class of one call. preview_watch is heavy, but a body previewed in the last
// 15 minutes comes from the cache and counts as a read.
function callClass(auth: TeamContext, name: McpToolName, args: unknown): CallClass {
  if (name !== 'preview_watch') return mcpTools[name].cls
  try {
    const { input, options } = previewRequest(args as McpArgs<'preview_watch'>)
    return cachedPreview(previewCacheKey(auth.teamId, input, options)) ? 'reads' : 'heavy'
  }
  catch {
    return 'heavy'
  }
}

function cveListPage(page: Awaited<ReturnType<typeof searchCves>>) {
  return {
    notice: untrustedNotice,
    total: page.total,
    page: page.page,
    pageSize: page.pageSize,
    hasMore: page.hasMore,
    items: page.items.map(item => cveListItem(item)),
  }
}

function toolResult(value: unknown): CallToolResult {
  return { content: [{ type: 'text', text: JSON.stringify(value) }] }
}

function toolError(message: string): CallToolResult {
  return { content: [{ type: 'text', text: message }], isError: true }
}

// What a failed call tells the agent: the same refusals the REST API gives (404 for a
// watch that is not yours, 422 for a channel that is not yours, 409 for a key clash) and
// the validation problems. Anything else is ours to log, not to show.
function refusalText(err: unknown): string | null {
  if (err instanceof z.ZodError) {
    return `Invalid input: ${err.issues.map(i => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ')}`.slice(0, 1000)
  }
  const { statusCode, statusMessage } = err as { statusCode?: number, statusMessage?: string }
  if (typeof statusCode === 'number' && statusCode >= 400 && statusCode < 500) return `${statusMessage || 'Refused'} (${statusCode})`
  return null
}

// The driver's own message when there is one, never the query: Drizzle's carries the
// bound values, which here are the user's watch data.
function reasonOf(err: unknown): string {
  const cause = err instanceof Error ? err.cause : undefined
  const message = cause instanceof Error ? cause.message : err instanceof Error ? err.name : 'unknown'
  return message.slice(0, 300)
}

// One tool call: the scope, then fair use (a call that is refused is not counted), then
// the handler. Arguments are never logged, only who called what and how it went.
async function runTool(auth: TeamContext, name: McpToolName, args: unknown): Promise<CallToolResult> {
  const meta = mcpTools[name]
  const started = performance.now()
  const log = (outcome: string, extra: Record<string, unknown> = {}) => {
    const fields = { tool: name, userId: auth.userId, teamId: auth.teamId, tokenId: auth.tokenId, outcome, ms: Math.round(performance.now() - started), ...extra }
    if (outcome === 'ok') logger.debug('mcp tool call', fields)
    else if (outcome === 'error') logger.error('mcp tool call', fields)
    else logger.info('mcp tool call', fields)
  }

  if (!hasScope(auth.scopes, meta.scope)) {
    log('no_scope')
    return toolError(auth.role === 'viewer'
      ? `Your role in this team is viewer, so ${name} is refused. A team admin can change your role.`
      : `This token has no ${meta.scope} access, so ${name} is refused. Create a token with ${meta.scope} access on the API tokens page of CveWatch.`)
  }
  const fair = await consumeFairUse(auth, callClass(auth, name, args))
  if (!fair.allowed) {
    log('rate_limited', { resource: fair.resource })
    return toolError(deniedFrom(fair).message)
  }
  try {
    const result = await (handlers[name] as (a: TeamContext, x: unknown) => Promise<unknown>)(auth, args)
    log('ok')
    return toolResult(result)
  }
  catch (err) {
    const refusal = refusalText(err)
    if (refusal) {
      log('refused')
      return toolError(refusal)
    }
    log('error', { reason: reasonOf(err) })
    return toolError('Something went wrong on our side. Try again later.')
  }
}

export function buildMcpServer(auth: TeamContext): McpServer {
  const server = new McpServer({ name: 'cvewatch', version: pkg.version }, { instructions: mcpInstructions })
  server.server.onerror = err => logger.debug('mcp protocol error', { reason: reasonOf(err) })
  for (const name of mcpToolNames) {
    const { title, description, annotations, input } = mcpTools[name]
    server.registerTool(name, { title, description, annotations, inputSchema: input as z.ZodObject }, (args: unknown) => runTool(auth, name, args))
  }
  return server
}

// A browser page on another site must not be able to talk to the endpoint. The spec asks
// servers to check Origin; tools and scripts send none, so they are not affected.
function refuseForeignOrigin(event: H3Event) {
  const origin = getHeader(event, 'origin')
  if (origin) assertSameOrigin(event, origin)
}

export async function handleMcpPost(event: H3Event): Promise<Response> {
  refuseForeignOrigin(event)
  // The cookie is never accepted here: a request that names no token is a 401, which
  // also keeps this route out of reach of CSRF.
  if (!parseBearer(getHeader(event, 'authorization')).present) unauthorized(event, 'A bearer token is required')
  const auth = await requireTeam(event)

  const server = buildMcpServer(auth)
  // Plain JSON answers: no tool streams anything, so there is no event stream to hold open.
  const transport = new WebStandardStreamableHTTPServerTransport({ enableJsonResponse: true, maxRequestBodySize: maxBodyBytes })
  await server.connect(transport)
  try {
    return await transport.handleRequest(toWebRequest(event))
  }
  finally {
    await server.close().catch(() => {})
  }
}
