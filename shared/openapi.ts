import { z } from 'zod'
import { alertEvents } from './alert-event'
import { cveSorts } from './cve-filters'
import { defaultLimits } from './entitlements'
import { tokenScopes } from './api-auth'
import { alertFeedbackSchema, channelUpdateSchema, profileSchema, watchInputSchema, watchKeyPattern, watchPreviewInputSchema } from './validation'
import { aiTriageModes } from './types'
import { watchModes } from './schedule'
import { feedbackValues, triageStatuses } from './triage'
import { conditionMatches, verdicts } from './conditions'

// OpenAPI 3.1 description of /api/v1, served at /api/v1/openapi.json. The request bodies
// are generated from the same zod schemas the handlers validate with, so they cannot
// drift; paths, parameters and responses are written here. tests/unit/openapi.test.ts
// fails when a file under server/api/v1 has no entry in `operations`, or the other way round.

type Method = 'get' | 'post' | 'put' | 'patch' | 'delete'

interface Operation {
  id: string
  method: Method
  // OpenAPI path template, e.g. /api/v1/watches/{id}.
  path: string
  summary: string
  description?: string
  tag: string
  // Public operations need no token and count against nothing.
  scope: 'read' | 'write' | 'public'
  // Which fair-use class the call is counted in (see GET /api/v1/account/usage).
  limit: 'reads' | 'heavy' | 'writes' | 'burst only' | 'none'
  parameters?: Param[]
  body?: string
  response: { status: '200' | '201' | '204', schema?: unknown, description: string }
  notFound?: boolean
  // The body can clash with something that already exists (a watch key).
  conflict?: boolean
}

interface Param {
  name: string
  in: 'path' | 'query'
  description: string
  required?: boolean
  schema: Record<string, unknown>
}

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` })
const idParam: Param = { name: 'id', in: 'path', required: true, description: 'UUID of the watch.', schema: { type: 'string', format: 'uuid' } }
const alertIdParam: Param = { name: 'id', in: 'path', required: true, description: 'UUID of the alert, as returned in the alert list of a watch.', schema: { type: 'string', format: 'uuid' } }
const channelIdParam: Param = { name: 'id', in: 'path', required: true, description: 'UUID of the channel, as returned by the channel list.', schema: { type: 'string', format: 'uuid' } }
const pageParam: Param = { name: 'page', in: 'query', description: 'Page number, 50 results per page.', schema: { type: 'integer', minimum: 1, maximum: 200, default: 1 } }

const filterParams: Param[] = [
  { name: 'q', in: 'query', description: 'Search terms; every term has to occur in the record. A CVE or GHSA id jumps to that record.', schema: { type: 'string', maxLength: 100 } },
  { name: 'severity', in: 'query', description: 'CVSS severity preset.', schema: { type: 'string', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] } },
  { name: 'minCvss', in: 'query', description: 'Minimum CVSS score.', schema: { type: 'number', minimum: 0, maximum: 10 } },
  { name: 'maxCvss', in: 'query', description: 'Maximum CVSS score.', schema: { type: 'number', minimum: 0, maximum: 10 } },
  { name: 'unscored', in: 'query', description: 'With a score range: also return CVEs without a score.', schema: { type: 'string', enum: ['1'] } },
  { name: 'minEpss', in: 'query', description: 'Minimum EPSS in percent.', schema: { type: 'number', minimum: 0, maximum: 100 } },
  { name: 'within', in: 'query', description: 'Published within the last 24 hours, 7, 30 or 90 days, or one year.', schema: { type: 'string', enum: ['24h', '7d', '30d', '90d', '1y'] } },
  { name: 'from', in: 'query', description: 'Published on or after this UTC date.', schema: { type: 'string', format: 'date' } },
  { name: 'to', in: 'query', description: 'Published on or before this UTC date.', schema: { type: 'string', format: 'date' } },
  { name: 'vendor', in: 'query', description: 'Vendor name (partial), repeatable up to 10 times.', schema: { type: 'array', items: { type: 'string' }, maxItems: 10 } },
  { name: 'product', in: 'query', description: 'Product name (partial), repeatable up to 10 times.', schema: { type: 'array', items: { type: 'string' }, maxItems: 10 } },
  { name: 'cwe', in: 'query', description: 'Weakness id, for example CWE-79 or 79.', schema: { type: 'string' } },
  { name: 'ransomware', in: 'query', description: 'Only KEV entries known to be used in ransomware.', schema: { type: 'string', enum: ['1'] } },
  { name: 'sort', in: 'query', description: 'Order of the results.', schema: { type: 'string', enum: [...cveSorts] } },
]
const kevParam: Param = { name: 'kev', in: 'query', description: 'Only CVEs in the CISA KEV catalog.', schema: { type: 'string', enum: ['1'] } }

export const operations: Operation[] = [
  {
    id: 'searchCves', method: 'get', path: '/api/v1/cves', summary: 'Search CVEs', tag: 'CVEs', scope: 'read', limit: 'reads',
    parameters: [...filterParams, kevParam, pageParam],
    response: { status: '200', schema: ref('CvePage'), description: 'One page of CVEs.' },
  },
  {
    id: 'getCve', method: 'get', path: '/api/v1/cves/{id}', summary: 'Get one CVE', tag: 'CVEs', scope: 'read', limit: 'reads',
    parameters: [{ name: 'id', in: 'path', required: true, description: 'CVE or GHSA id.', schema: { type: 'string', examples: ['CVE-2024-3094'] } }],
    response: { status: '200', schema: ref('CveRecord'), description: 'The full record.' }, notFound: true,
  },
  {
    id: 'listKev', method: 'get', path: '/api/v1/kev', summary: 'List Known Exploited Vulnerabilities', tag: 'CVEs', scope: 'read', limit: 'reads',
    description: 'The CISA KEV catalog, newest addition first unless `sort` says otherwise.',
    parameters: [...filterParams, pageParam],
    response: { status: '200', schema: ref('CvePage'), description: 'One page of KEV entries.' },
  },
  {
    id: 'listWatches', method: 'get', path: '/api/v1/watches', summary: 'List your watches', tag: 'Watches', scope: 'read', limit: 'reads',
    response: { status: '200', schema: { type: 'array', items: ref('Watch') }, description: 'Your watches.' },
  },
  {
    id: 'createWatch', method: 'post', path: '/api/v1/watches', summary: 'Create a watch', tag: 'Watches', scope: 'write', limit: 'writes',
    description: 'A `key` is optional. A key that one of your watches already has is refused with 409, so a rerun cannot create a duplicate. MCP `upsert_watch` creates or updates by key in one call. `profile` states what you know about your stack (see the schema); `aiTriage` says what happens to alerts judged not relevant and defaults to `label`.',
    body: 'WatchInput', conflict: true, response: { status: '201', schema: ref('Watch'), description: 'The new watch.' },
  },
  {
    id: 'getWatch', method: 'get', path: '/api/v1/watches/{id}', summary: 'Get a watch', tag: 'Watches', scope: 'read', limit: 'reads',
    parameters: [idParam], response: { status: '200', schema: ref('Watch'), description: 'The watch.' }, notFound: true,
  },
  {
    id: 'replaceWatch', method: 'put', path: '/api/v1/watches/{id}', summary: 'Replace a watch', tag: 'Watches', scope: 'write', limit: 'writes',
    description: 'Takes the same body as create and replaces the watch, its channels and its routes. Leave `key`, `profile` and `aiTriage` out to keep what the watch has; send `key` as null to remove the key and `profile` as {} to forget every fact.',
    parameters: [idParam], body: 'WatchInput', conflict: true, response: { status: '200', schema: ref('Watch'), description: 'The updated watch.' }, notFound: true,
  },
  {
    id: 'deleteWatch', method: 'delete', path: '/api/v1/watches/{id}', summary: 'Delete a watch', tag: 'Watches', scope: 'write', limit: 'writes',
    parameters: [idParam], response: { status: '204', description: 'Deleted, with its alert history.' }, notFound: true,
  },
  {
    id: 'listWatchAlerts', method: 'get', path: '/api/v1/watches/{id}/alerts', summary: 'List the alerts of a watch', tag: 'Watches', scope: 'read', limit: 'reads',
    description: 'The latest 100 alerts, newest first. With the relevance check on, each alert carries its verdict and the reason, and `outcome` says where it went.',
    parameters: [idParam], response: { status: '200', schema: { type: 'array', items: ref('Alert') }, description: 'Alerts.' }, notFound: true,
  },
  {
    id: 'rateAlertVerdict', method: 'post', path: '/api/v1/alerts/{id}/feedback', summary: 'Say whether the verdict on an alert was right', tag: 'Watches', scope: 'write', limit: 'writes',
    description: 'Stores `correct` or `wrong` on one of your alerts, or `null` to take it back. Only an alert that has a verdict can be rated (422 otherwise). The label is kept with the alert and included in the export of the team owner\'s account.',
    parameters: [alertIdParam], body: 'AlertFeedbackInput', response: { status: '200', schema: ref('AlertFeedback'), description: 'The stored feedback.' }, notFound: true,
  },
  {
    id: 'previewWatch', method: 'post', path: '/api/v1/watches/preview', summary: 'Preview what a watch would have caught', tag: 'Watches', scope: 'read', limit: 'heavy',
    description: 'Runs rules and filters over the CVEs of the last N days without saving anything. Scans up to 3,000 rows, so it has the smallest daily limit; the same body again within 15 minutes is answered from a cache (`cached: true`) and counts as a read. Send `profile` (facts as in a watch, null or an empty list for unknown) and/or `aiTriage` to also get the verdict and delivery each match would have, from the analyses already stored. Send `routes` (as in a watch) to see which channels each match would reach.',
    body: 'PreviewInput', response: { status: '200', schema: ref('Preview'), description: 'The matches, with the total.' },
  },
  {
    id: 'listChannels', method: 'get', path: '/api/v1/channels', summary: 'List your channels', tag: 'Channels', scope: 'read', limit: 'reads',
    description: 'Channels are created in the web app; PATCH changes their texts and settings. Their webhook URLs and chat ids are never returned, only a hint.',
    response: { status: '200', schema: { type: 'array', items: ref('Channel') }, description: 'Your channels.' },
  },
  {
    id: 'updateChannel', method: 'patch', path: '/api/v1/channels/{id}', summary: 'Change a channel\'s texts and settings', tag: 'Channels', scope: 'write', limit: 'writes',
    description: 'Sets the default message text for watches without their own (`template`), the weekly check-in text (`checkinTemplate`), the check-in schedule, `groupAlerts` and the name. Fields left out keep their value; `null` or a blank text goes back to the built-in one. A text with an unknown placeholder or an unclosed section is refused with 400. The channel itself (its URL or chat) is made in the web app, and a disabled channel is turned back on there. docs/messages.md lists the placeholders.',
    parameters: [channelIdParam], body: 'ChannelUpdate', response: { status: '200', schema: ref('Channel'), description: 'The channel as it is now.' }, notFound: true,
  },
  {
    id: 'getUsage', method: 'get', path: '/api/v1/account/usage', summary: 'Plan, limits and usage today', tag: 'Account', scope: 'read', limit: 'burst only',
    description: 'Counts only against the per-minute limit, so it works after a daily limit is used up.',
    response: { status: '200', schema: ref('Usage'), description: 'Your plan, its limits and the calls counted today (UTC).' },
  },
  {
    id: 'getOpenApi', method: 'get', path: '/api/v1/openapi.json', summary: 'This document', tag: 'Account', scope: 'public', limit: 'none',
    response: { status: '200', description: 'The OpenAPI 3.1 description of this API.' },
  },
]

// OpenAPI 3.1 speaks JSON Schema 2020-12 natively. `io: 'input'` describes what a client
// sends (defaults make fields optional), not what the handler ends up with.
function jsonSchema(schema: z.ZodType): Record<string, unknown> {
  const out: Record<string, unknown> = z.toJSONSchema(schema, { target: 'draft-2020-12', io: 'input', unrepresentable: 'any' })
  delete out.$schema
  return out
}

const nullable = (schema: Record<string, unknown>) => ({ ...schema, type: [schema.type, 'null'] })
const dateTime = { type: 'string', format: 'date-time' }

function schemas(): Record<string, unknown> {
  const cveListItem = {
    type: 'object',
    properties: {
      id: { type: 'string', examples: ['CVE-2024-3094'] },
      title: nullable({ type: 'string' }),
      description: { type: 'string', description: 'First 240 characters.' },
      publishedAt: nullable(dateTime),
      cvssScore: nullable({ type: 'number' }),
      cvssSeverity: nullable({ type: 'string' }),
      kevAddedAt: nullable({ type: 'string', format: 'date' }),
      kevDueDate: nullable({ type: 'string', format: 'date' }),
      kevRansomware: nullable({ type: 'boolean' }),
      epss: nullable({ type: 'number', description: 'Probability of exploitation in the next 30 days, 0 to 1.' }),
      affected: { type: 'array', items: { type: 'object', properties: { vendor: { type: 'string' }, product: { type: 'string' } } } },
      names: { type: 'array', items: { type: 'string' }, description: 'Names given to the vulnerability, for example Log4Shell.' },
    },
  }
  return {
    Error: {
      type: 'object',
      properties: {
        statusCode: { type: 'integer' },
        statusMessage: { type: 'string' },
        message: { type: 'string' },
        data: {},
      },
      required: ['statusCode', 'statusMessage'],
    },
    RateLimited: {
      type: 'object',
      description: 'The 429 body: which limit refused the call and when it resets.',
      properties: {
        statusCode: { const: 429 },
        statusMessage: { type: 'string' },
        message: { type: 'string' },
        data: {
          type: 'object',
          properties: {
            code: { const: 'rate_limited' },
            resource: { type: 'string', enum: ['burst', 'reads', 'heavy', 'writes'] },
            limit: { type: 'integer' },
            window: { type: 'string', enum: ['minute', 'day'] },
            resetAt: dateTime,
            retryAfterSeconds: { type: 'integer' },
            plan: { type: 'string', enum: ['free', 'supporter'] },
            message: { type: 'string' },
          },
        },
      },
    },
    CvePage: {
      type: 'object',
      properties: {
        total: { type: 'integer' },
        page: { type: 'integer' },
        pageSize: { type: 'integer' },
        hasMore: { type: 'boolean' },
        items: { type: 'array', items: cveListItem },
      },
    },
    CveRecord: {
      type: 'object',
      description: 'A CVE record with scoring, CVSS vector columns, affected products and versions, references, EPSS and KEV data. Fields may be added.',
      additionalProperties: true,
      properties: {
        ...cveListItem.properties,
        cvssVector: nullable({ type: 'string' }),
        cwes: { type: 'array', items: { type: 'string' } },
        changes: {
          type: 'array',
          description: 'Score history, oldest first: EPSS crossing 10, 50 or 90 percent between two daily score files, and CVSS score changes. KEV is dated by kevAddedAt.',
          items: {
            type: 'object',
            properties: {
              field: { type: 'string', enum: ['epss', 'cvss'] },
              from: nullable({ type: 'number' }),
              to: nullable({ type: 'number' }),
              changedAt: dateTime,
            },
          },
        },
      },
    },
    WatchInput: jsonSchema(watchInputSchema),
    PreviewInput: jsonSchema(watchPreviewInputSchema),
    AlertFeedbackInput: jsonSchema(alertFeedbackSchema),
    ChannelUpdate: jsonSchema(channelUpdateSchema),
    AlertFeedback: {
      type: 'object',
      properties: { id: { type: 'string', format: 'uuid' }, feedback: nullable({ type: 'string', enum: [...feedbackValues] }) },
    },
    Watch: {
      type: 'object',
      description: 'The watch as stored: the fields of WatchInput plus ids and timestamps. `routes` has one entry per linked channel.',
      additionalProperties: true,
      properties: {
        id: { type: 'string', format: 'uuid' },
        key: nullable({ type: 'string', pattern: watchKeyPattern.source, description: 'Your own handle for the watch, unique per team, for example stack:api-prod. Null when none is set.' }),
        name: { type: 'string' },
        enabled: { type: 'boolean' },
        rules: { type: 'array', items: { type: 'object' } },
        filters: { type: 'object' },
        mode: { type: 'string', enum: [...watchModes], description: 'instant sends each alert at once; daily and weekly collect them into one digest.' },
        digestHour: { type: 'integer', minimum: 0, maximum: 23, description: 'Hour of the digest in digestTimeZone. Also used by an instant watch for alerts that downgrade moves to the digest.' },
        digestDay: { type: 'integer', minimum: 1, maximum: 7, description: 'Weekday of a weekly digest, 1 (Monday) to 7 (Sunday).' },
        digestTimeZone: { type: 'string', description: 'IANA time zone of the digest, for example Europe/Prague.' },
        profile: { ...jsonSchema(profileSchema), description: 'The exposure profile: facts about your stack that the relevance check reads. An empty object means nothing is known.' },
        aiTriage: { type: 'string', enum: [...aiTriageModes], description: 'What happens to alerts judged not relevant: off, label (send at once, attach the verdict), downgrade (daily digest) or suppress (not sent).' },
        channelIds: { type: 'array', items: { type: 'string', format: 'uuid' } },
        routes: { type: 'array', items: { type: 'object', properties: { channelId: { type: 'string', format: 'uuid' }, conditions: { type: 'array', items: { type: 'object' }, description: 'Conditions and `{ match, conditions }` groups, as in WatchInput.' }, match: { type: 'string', enum: [...conditionMatches], description: 'How the top list combines: every entry has to hold (all), one is enough (any) or none may hold (none).' }, template: nullable({ type: 'string' }) } } },
        alertsLast30Days: { type: 'integer', description: 'Only in the list.' },
        createdAt: dateTime,
        updatedAt: dateTime,
      },
    },
    Preview: {
      type: 'object',
      properties: {
        total: { type: 'integer' },
        items: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: true,
            properties: {
              id: { type: 'string' },
              matchedBy: { type: 'string' },
              verdict: {
                type: 'object',
                description: 'Only with `profile` or `aiTriage` in the request. A CVE without a stored analysis is unsure.',
                properties: {
                  value: { type: 'string', enum: [...verdicts] },
                  rule: { type: 'string' },
                  reason: { type: 'string', description: 'Short English text.' },
                  facts: { type: 'array', items: { type: 'string' } },
                },
              },
              delivery: { type: 'string', enum: ['sent', 'digest', 'not_sent'], description: 'What the triage mode would do with the match. Only with `profile` or `aiTriage` in the request.' },
              deliveredTo: { type: 'array', items: { type: 'string', format: 'uuid' }, description: 'The channels whose route lets the match through. Only with `routes` in the request.' },
            },
          },
        },
        cached: { type: 'boolean', description: 'True when the answer came from the 15-minute cache (counted as a read).' },
        routing: {
          type: 'array',
          description: 'Per channel of `routes`, how many of all matches it would get and how many its route holds back. Only with `routes` in the request.',
          items: { type: 'object', properties: { channelId: { type: 'string', format: 'uuid' }, name: { type: 'string' }, delivered: { type: 'integer' }, blocked: { type: 'integer' } } },
        },
        keywords: {
          type: 'array',
          description: 'Per keyword rule: its matches, the vendors they name, and a product rule when one vendor ships a product of that name.',
          items: {
            type: 'object',
            properties: {
              keyword: { type: 'string' },
              matches: { type: 'integer' },
              vendorCount: { type: 'integer' },
              vendors: { type: 'array', items: { type: 'object', properties: { vendor: { type: 'string' }, matches: { type: 'integer' } } } },
              suggestion: { type: 'object', properties: { rule: { type: 'object' }, matches: { type: 'integer' } } },
            },
          },
        },
        triage: {
          type: 'object',
          description: 'Counts over the listed matches. Only with `profile` or `aiTriage` in the request.',
          properties: {
            mode: { type: 'string', enum: ['off', 'label', 'downgrade', 'suppress'] },
            verdicts: { type: 'object', properties: { relevant: { type: 'integer' }, unsure: { type: 'integer' }, not_relevant: { type: 'integer' } } },
            deliveries: { type: 'object', properties: { sent: { type: 'integer' }, digest: { type: 'integer' }, not_sent: { type: 'integer' } } },
          },
        },
      },
    },
    Channel: {
      type: 'object',
      properties: {
        id: { type: 'string', format: 'uuid' },
        type: { type: 'string', enum: ['slack', 'discord', 'teams', 'telegram', 'webhook'] },
        name: { type: 'string' },
        hint: { type: 'string' },
        heartbeat: { type: 'boolean', description: 'Whether the channel gets the weekly check-in message.' },
        heartbeatDay: { type: 'integer', minimum: 1, maximum: 7, description: 'Weekday of the check-in, 1 (Monday) to 7 (Sunday).' },
        heartbeatHour: { type: 'integer', minimum: 0, maximum: 23, description: 'Hour of the check-in in heartbeatTimeZone.' },
        heartbeatTimeZone: { type: 'string', description: 'IANA time zone of the check-in, for example Europe/Prague.' },
        groupAlerts: { type: 'boolean', description: 'When several watches alert the same CVE to this channel at once, one message carries them all. Not used by webhooks, which get one item per alert.' },
        template: nullable({ type: 'string', description: 'Default message text for watches that link this channel without a template of their own.' }),
        checkinTemplate: nullable({ type: 'string', description: 'Text of the weekly check-in, null for the built-in style.' }),
        lastSuccessAt: nullable(dateTime),
        lastErrorAt: nullable(dateTime),
        lastError: nullable({ type: 'string' }),
        disabledAt: nullable(dateTime),
        createdAt: dateTime,
      },
    },
    Alert: {
      type: 'object',
      properties: {
        id: { type: 'string', format: 'uuid' },
        kind: { type: 'string', enum: ['cve', 'kev', 'release'] },
        event: { type: 'string', enum: [...alertEvents], description: 'Why the alert came: new (a CVE published in the last 48 hours), updated (an older CVE whose record changed), kev (just added to CISA KEV), epss (its EPSS crossed a minimum), release.' },
        subjectKey: { type: 'string' },
        matchedBy: { type: 'string' },
        createdAt: dateTime,
        cveTitle: nullable({ type: 'string' }),
        cvssScore: nullable({ type: 'number' }),
        cvssSeverity: nullable({ type: 'string' }),
        releaseUrl: nullable({ type: 'string' }),
        triageStatus: { type: 'string', enum: [...triageStatuses], description: 'none: no relevance check. pending: waiting for the analysis of the CVE text. done: checked. timed_out: sent without a verdict because the check took too long or failed.' },
        outcome: { type: 'string', enum: ['checking', 'sent', 'digest', 'digest_sent', 'not_sent'], description: 'Where the alert went: sent to channels, waiting for or included in the daily digest, held while checked, or not sent (suppressed, or no channel route accepted it).' },
        verdict: nullable({
          type: 'object',
          description: 'The watch\'s verdict on the CVE. Null without a relevance check or before one is made.',
          properties: {
            value: { type: 'string', enum: [...verdicts] },
            rule: { type: 'string' },
            reason: { type: 'string', description: 'Short English text.' },
            reasonKey: nullable({ type: 'string' }),
            reasonParams: { type: 'object', additionalProperties: true },
            facts: { type: 'array', items: { type: 'string' }, description: 'Ids of the profile facts the rule read.' },
          },
        }),
        feedback: nullable({ type: 'string', enum: [...feedbackValues] }),
        feedbackAt: nullable(dateTime),
      },
    },
    Usage: {
      type: 'object',
      properties: {
        plan: { type: 'string', enum: ['free', 'supporter'] },
        limits: {
          type: 'object',
          properties: {
            burstPerMinute: { type: 'integer' }, readsPerDay: { type: 'integer' }, heavyPerDay: { type: 'integer' }, writesPerDay: { type: 'integer' }, activeTokens: { type: 'integer' },
            watchesPerTeam: { type: 'integer' }, channelsPerTeam: { type: 'integer' }, membersPerTeam: { type: 'integer' }, pendingInvites: { type: 'integer' }, ownedTeams: { type: 'integer' },
          },
        },
        usage: { type: 'object', properties: { reads: { type: 'integer' }, heavy: { type: 'integer' }, writes: { type: 'integer' } } },
        resetsAt: dateTime,
        tokens: { type: 'object', properties: { active: { type: 'integer' }, limit: { type: 'integer' } } },
      },
    },
  }
}

const rateHeaders = {
  'RateLimit-Limit': { description: 'The limit this response reports: the daily limit of the call\'s class, or the limit that refused the call.', schema: { type: 'integer' } },
  'RateLimit-Remaining': { description: 'Calls left in that limit.', schema: { type: 'integer' } },
  'RateLimit-Reset': { description: 'Seconds until that limit resets (00:00 UTC for daily limits).', schema: { type: 'integer' } },
  'RateLimit-Resource': { description: 'Which limit: reads, heavy, writes or burst.', schema: { type: 'string', enum: ['burst', 'reads', 'heavy', 'writes'] } },
}

function errorResponse(description: string, schema = 'Error', headers?: Record<string, unknown>) {
  return { description, ...(headers ? { headers } : {}), content: { 'application/json': { schema: ref(schema) } } }
}

function pathItem(op: Operation) {
  const ok = {
    description: op.response.description,
    ...(op.scope === 'public' ? {} : { headers: rateHeaders }),
    ...(op.response.schema ? { content: { 'application/json': { schema: op.response.schema } } } : {}),
  }
  if (op.scope === 'public') {
    return { operationId: op.id, summary: op.summary, tags: [op.tag], security: [], responses: { [op.response.status]: ok } }
  }
  const responses: Record<string, unknown> = {
    [op.response.status]: ok,
    401: errorResponse('Missing, malformed, revoked or expired token.'),
    403: errorResponse('The token lacks the required scope, or the account is suspended.'),
    429: errorResponse('A fair-use limit is used up. Retry-After says when to try again.', 'RateLimited', { 'Retry-After': { schema: { type: 'integer' } }, ...rateHeaders }),
  }
  if (op.notFound) responses[404] = errorResponse('Not found, or not yours.')
  if (op.body || op.parameters?.some(p => p.in === 'query')) responses[400] = errorResponse('The request did not validate.')
  if (op.body) responses[422] = errorResponse('Valid but refused, for example a channel that is not yours or a plan limit.')
  if (op.conflict) responses[409] = errorResponse('Another of your watches already uses this key.')
  const limitText = op.limit === 'burst only' ? 'only the per-minute limit' : `the "${op.limit}" daily class`
  return {
    operationId: op.id,
    summary: op.summary,
    description: `${op.description ? `${op.description}\n\n` : ''}Needs the \`${op.scope}\` scope. Counted in ${limitText}.`,
    tags: [op.tag],
    security: [{ bearer: [op.scope] }],
    ...(op.parameters?.length ? { parameters: op.parameters } : {}),
    ...(op.body ? { requestBody: { required: true, content: { 'application/json': { schema: ref(op.body) } } } } : {}),
    responses,
  }
}

// The version of the API contract (not of the app): it changes when /api/v1 does.
export const apiVersion = '1.0.0'

export function buildOpenApi(serverUrl: string) {
  const paths: Record<string, Record<string, unknown>> = {}
  for (const op of operations) {
    paths[op.path] ??= {}
    paths[op.path]![op.method] = pathItem(op)
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'CVEWatch API',
      version: apiVersion,
      summary: 'Search CVEs and KEV, and manage your team\'s watches with a personal access token.',
      description: [
        'Create a token on the API tokens page of the web app and send it as `Authorization: Bearer cvw_...`.',
        'The cookie session is not accepted here. The same token also works with the MCP server at `/mcp`, for AI agents.',
        'A token acts as you in the team it was created in, with at most your current role there: a viewer can only read, and the token stops working when you leave the team.',
        '',
        `Fair use is counted per team, not per token or member, on the plan of the team's owner. Free plan: ${defaultLimits.free.burstPerMinute} calls a minute, ${defaultLimits.free.readsPerDay} reads, ${defaultLimits.free.heavyPerDay} previews and ${defaultLimits.free.writesPerDay} writes a day (UTC), ${defaultLimits.free.activeTokens} active tokens.`,
        'The supporter plan raises each of them. Every response carries `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and `RateLimit-Resource`; a refused call is a 429 with `Retry-After`.',
        'GET /api/v1/account/usage shows your live numbers. Alerts to your channels are never limited.',
      ].join('\n'),
      license: { name: 'AGPL-3.0-only', url: 'https://www.gnu.org/licenses/agpl-3.0.html' },
    },
    servers: [{ url: serverUrl }],
    tags: [{ name: 'CVEs' }, { name: 'Watches' }, { name: 'Channels' }, { name: 'Account' }],
    paths,
    components: {
      securitySchemes: {
        bearer: {
          type: 'http',
          scheme: 'bearer',
          description: `A personal access token (cvw_...). Scopes: ${tokenScopes.join(', ')}; write includes read.`,
        },
      },
      schemas: schemas(),
    },
  }
}

// The /api/v1 route files, as "METHOD /path" strings, for the coverage test.
export function documentedRoutes(): string[] {
  return operations.map(op => `${op.method.toUpperCase()} ${op.path}`).sort()
}
