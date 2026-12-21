import { z } from 'zod'
import { tokenScopes } from './api-auth'
import { conditionFields, conditionMatches, conditionOps, conditionProblem, conditionTreeProblem, maxConditionEntries, watchConditionLimits } from './conditions'
import type { ConditionNode, ConditionTreeLimits } from './conditions'
import { feedMaxPage } from './paging'
import { plans } from './entitlements'
import { catalogSorts } from './catalog'
import { cveSorts } from './cve-filters'
import { assignableRoles, teamNameMax } from './teams'
import { maxModuleLength, maxModules, normalizeModules, osNames, profileFact, uniqueOs } from './profile'
import type { ProfileFactId } from './profile'
import { isValidTimeZone, watchModes } from './schedule'
import { checkinProblems, checkinProblemText, checkinSampleIds } from './checkin'
import { maxTemplateLength, templateProblems, templateProblemText, templateSampleIds } from './template'
import { feedbackValues } from './triage'
import { aiTriageModes, channelTypes, ecosystems } from './types'
import { isFloatingVersion } from './version-schemes'

const term = z.string().trim().min(2).max(100)

// Versions the user runs, for example "4.17.20". Each one is compared in the rule's
// ecosystem; text that is not a full version of it never excludes an alert. Tags and
// wildcards are refused outright, because they look like a filter and never act as one.
const runningVersion = z.string().trim().min(1).max(64)
  .refine(v => !isFloatingVersion(v), 'Use the release you run, such as 4.17.20, not a tag, wildcard or range (latest, 24.x, ^1.2.0)')
const runningVersions = z.array(runningVersion).max(20).optional()

export const ruleSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('keyword'), value: term }),
  z.object({ type: z.literal('product'), vendor: term.optional().or(z.literal('').transform(() => undefined)), product: term, versions: runningVersions, exclude: z.array(term).max(10).optional() }),
  z.object({ type: z.literal('package'), ecosystem: z.enum(ecosystems), name: z.string().trim().min(1).max(214), versions: runningVersions }),
  z.object({ type: z.literal('repo'), value: z.string().trim().toLowerCase().regex(/^[\w.-]+\/[\w.-]+$/, 'Use owner/name, for example keycloak/keycloak') }),
])

// One item of the team's inventory: a product (as the catalog names it, or typed) or an
// ecosystem package, with the versions the team runs and a short note (where it runs).
const inventoryNote = z.string().trim().max(200).nullable().optional()
  .transform(v => (v ? v : null))
export const inventoryItemSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('product'), vendor: z.string().trim().max(100).optional().default(''), product: term, versions: runningVersions, note: inventoryNote }),
  z.object({ kind: z.literal('package'), ecosystem: z.enum(ecosystems), name: z.string().trim().min(1).max(214), versions: runningVersions, note: inventoryNote }),
])
export type InventoryItemBody = z.infer<typeof inventoryItemSchema>
// Several at once, for "add all" and pasted lists; duplicates of stored items are skipped.
export const inventoryAddSchema = z.object({ items: z.array(inventoryItemSchema).min(1).max(100) })
export const inventoryPatchSchema = z.object({ versions: runningVersions, note: inventoryNote })

// One check of the condition engine. The field decides which ops and values are valid.
export const conditionSchema = z.object({
  field: z.enum(conditionFields),
  op: z.enum(conditionOps),
  value: z.union([z.string().max(100), z.number(), z.boolean(), z.array(z.string().max(100)).max(20)]).optional(),
}).superRefine((c, ctx) => {
  const problem = conditionProblem(c)
  if (problem) ctx.addIssue({ code: 'custom', message: problem, path: ['value'] })
})

// A condition or a group. Groups have `conditions`, conditions have `field`; a refused
// entry reports the errors of the shape it has, not zod's bare "Invalid input".
function nodeSchema<G extends z.ZodType>(group: G) {
  return z.union([conditionSchema, group], {
    error: (issue) => {
      const input = issue.input
      const isGroup = Boolean(input && typeof input === 'object' && 'conditions' in input)
      const first = (issue as { errors?: { path: PropertyKey[], message: string }[][] }).errors?.[isGroup ? 1 : 0]?.[0]
      if (!first) return undefined
      const at = first.path.map(String).join('.')
      if (!at) return first.message
      // A group inside a group already put its own path in front of its message.
      return /^[\w.]+: /.test(first.message) ? `${at}.${first.message}` : `${at}: ${first.message}`
    },
  })
}

const matchSchema = z.enum(conditionMatches)
  .describe('How the entries combine: "all" must hold (and), "any" is enough (or), "none" may hold (not).')
// Spelled out per level instead of recursive, so the JSON Schema of OpenAPI and MCP has no cycles.
const innerGroupSchema = z.object({ match: matchSchema, conditions: z.array(conditionSchema).max(maxConditionEntries) })
const groupSchema = z.object({ match: matchSchema, conditions: z.array(nodeSchema(innerGroupSchema)).max(maxConditionEntries) })

function treeSchema(limits: ConditionTreeLimits = {}) {
  return z.array(nodeSchema(groupSchema)).max(maxConditionEntries).superRefine((nodes, ctx) => {
    const problem = conditionTreeProblem(nodes as ConditionNode[], limits)
    if (problem) ctx.addIssue({ code: 'custom', message: problem })
  })
}

// Conditions with groups nested up to two levels: a list whose entries are conditions or
// `{ match, conditions }` groups. Used by channel routes.
export const conditionsSchema = treeSchema()
// A watch's own conditions: the same, without the per-alert fields (kind, verdict).
export const watchConditionsSchema = treeSchema(watchConditionLimits)

// Blank means no template. A placeholder or section we do not know is a typo, and an
// unclosed section would swallow text, so say so on save.
const templateText = z.string().trim().max(maxTemplateLength)
  .nullable()
  .transform(text => text || null)
  .superRefine((text, ctx) => {
    for (const problem of text ? templateProblems(text) : []) ctx.addIssue({ code: 'custom', message: templateProblemText(problem) })
  })
export const templateSchema = templateText.default(null)

// The weekly check-in text of a channel: the same engine with its own placeholders.
const checkinTemplateText = z.string().trim().max(maxTemplateLength)
  .nullable()
  .transform(text => text || null)
  .superRefine((text, ctx) => {
    for (const problem of text ? checkinProblems(text) : []) ctx.addIssue({ code: 'custom', message: checkinProblemText(problem) })
  })

// Which of a watch's alerts one linked channel gets, and how its message reads.
export const channelRouteSchema = z.object({
  channelId: z.uuid(),
  conditions: conditionsSchema.default([]),
  // "all" (default): every condition has to hold. "any": one is enough. "none": none may.
  match: z.enum(conditionMatches).default('all'),
  template: templateSchema,
})

export const filtersSchema = z.object({
  minCvss: z.number().min(0).max(10).nullable(),
  includeUnscored: z.boolean(),
  kevOnly: z.boolean(),
  minEpss: z.number().min(0).max(1).nullable(),
  exclude: z.array(term).max(50),
  notifyKev: z.boolean(),
  notifyReleases: z.boolean(),
  // Added later than the rest: a client that does not know them sends none.
  networkOnly: z.boolean().default(false),
  noPrivileges: z.boolean().default(false),
  noUserInteraction: z.boolean().default(false),
  kevBypass: z.boolean().default(true),
  includeUnscoredEpss: z.boolean().default(true),
  conditions: watchConditionsSchema.default([]),
  match: z.enum(conditionMatches).default('all'),
})

// The filters with every key optional and no default, for a patch: z.partial() keeps the
// defaults, so a key left out would come back as false and undo what the watch has.
export const filtersPatchSchema = z.object(Object.fromEntries(
  Object.entries(filtersSchema.shape).map(([name, field]) => [name, (field instanceof z.ZodDefault ? field.removeDefault() : field).optional()]),
)) as unknown as z.ZodType<Partial<z.output<typeof filtersSchema>>>

// One schema per fact of the exposure profile (shared/profile.ts). Each one is a plain
// value: whether it may be left out or set to null is decided below, for a full profile
// and for a patch.
const booleanFact = (id: ProfileFactId) => z.boolean().describe(profileFact(id).description)
const profileFields = {
  'internet_facing': booleanFact('internet_facing'),
  'auth.sso': booleanFact('auth.sso'),
  'auth.vpn': booleanFact('auth.vpn'),
  'admin_sso_only': booleanFact('admin_sso_only'),
  'os': z.array(z.enum(osNames)).max(osNames.length).transform(uniqueOs).describe(profileFact('os').description),
  'modules': z.array(z.string().trim().max(maxModuleLength)).max(maxModules).transform(normalizeModules).describe(profileFact('modules').description),
  'untrusted_shell_access': booleanFact('untrusted_shell_access'),
  'untrusted_users': booleanFact('untrusted_users'),
}

// The facts of a watch's exposure profile. Every key is optional and means "unknown"
// when left out. Strict, so a made-up fact is an error and not a profile nothing reads.
export const profileSchema = z.strictObject(profileFields).partial()

// For a patch (upsert_watch): no key is added by default, null or an empty list forgets
// a fact, and what the patch leaves out keeps its value.
export const profilePatchSchema = z.strictObject({
  'internet_facing': profileFields.internet_facing.nullable(),
  'auth.sso': profileFields['auth.sso'].nullable(),
  'auth.vpn': profileFields['auth.vpn'].nullable(),
  'admin_sso_only': profileFields.admin_sso_only.nullable(),
  'os': profileFields.os.nullable(),
  'modules': profileFields.modules.nullable(),
  'untrusted_shell_access': profileFields.untrusted_shell_access.nullable(),
  'untrusted_users': profileFields.untrusted_users.nullable(),
}).partial()

export const aiTriageSchema = z.enum(aiTriageModes)

// A handle the user or their AI agent picks for a watch ("stack:api-prod"), unique per
// user. MCP upsert_watch finds the watch by it, so a rerun updates instead of duplicating.
export const watchKeyPattern = /^[a-z0-9][a-z0-9:._-]{0,63}$/
export const watchKeySchema = z.string().regex(watchKeyPattern, 'Use 1 to 64 characters: lowercase letters, digits and : . _ - (starting with a letter or digit), for example stack:api-prod')

// An IANA time zone name such as Europe/Prague, or UTC.
export const timeZoneSchema = z.string().trim().min(1).max(64)
  .refine(isValidTimeZone, 'Use an IANA time zone name such as Europe/Prague or UTC')
export const hourSchema = z.number().int().min(0).max(23)
// ISO weekday: 1 is Monday, 7 is Sunday.
export const weekdaySchema = z.number().int().min(1).max(7)

export const watchInputSchema = z.object({
  // Left out keeps the watch's current key (the web form never sends one), null removes it.
  key: watchKeySchema.nullable().optional(),
  name: z.string().trim().min(1).max(80),
  enabled: z.boolean().default(true),
  rules: z.array(ruleSchema).min(1).max(100),
  filters: filtersSchema,
  mode: z.enum(watchModes),
  // The hour of the digest in `digestTimeZone`, and the weekday of a weekly one. Day and
  // zone left out keep what the watch has (a new one: Monday, UTC), so an older client
  // that sends only `digestHour` cannot move the digest to another zone.
  digestHour: hourSchema,
  digestDay: weekdaySchema.optional(),
  digestTimeZone: timeZoneSchema.optional(),
  channelIds: z.array(z.uuid()).max(20),
  // Optional per-channel route; a linked channel without an entry gets everything in the default text.
  routes: z.array(channelRouteSchema).max(20).default([]),
  // Like `key`, left out keeps what the watch has (and starts a new one with an empty
  // profile and the default triage mode), so a client that does not know them cannot wipe them.
  profile: profileSchema.optional(),
  aiTriage: aiTriageSchema.optional(),
}).superRefine((watch, ctx) => {
  const linked = new Set(watch.channelIds)
  const seen = new Set<string>()
  watch.routes.forEach((route, index) => {
    if (!linked.has(route.channelId) || seen.has(route.channelId)) {
      ctx.addIssue({ code: 'custom', message: 'Each route must belong to a different linked channel', path: ['routes', index, 'channelId'] })
    }
    seen.add(route.channelId)
  })
})
export type WatchInput = z.infer<typeof watchInputSchema>

// What the owner says about the verdict on one alert; null takes the answer back.
export const alertFeedbackSchema = z.object({
  feedback: z.enum(feedbackValues).nullable(),
})

export const previewInputSchema = z.object({
  rules: z.array(ruleSchema).min(1).max(100),
  filters: filtersSchema,
  days: z.number().int().min(1).max(90).default(30),
})

// The preview of /api/v1 and MCP. With a profile or a triage mode it also says what the
// relevance check would make of each match; the profile is a patch on an empty one, so
// null or an empty list means "unknown", exactly as in upsert_watch.
export const watchPreviewInputSchema = previewInputSchema.extend({
  profile: profilePatchSchema.optional(),
  aiTriage: aiTriageSchema.optional(),
  // The routes you plan to save: each match then says which channels it would reach.
  routes: z.array(channelRouteSchema).max(20).optional().refine(
    routes => !routes || new Set(routes.map(r => r.channelId)).size === routes.length,
    'Each route must name a different channel',
  ),
})

export const channelInputSchema = z.object({
  type: z.enum(channelTypes).exclude(['telegram']),
  name: z.string().trim().min(1).max(80),
  url: z.string().trim().url().max(2000),
  heartbeat: z.boolean().default(false),
  // When the weekly check-in goes out.
  heartbeatDay: weekdaySchema.default(1),
  heartbeatHour: hourSchema.default(8),
  heartbeatTimeZone: timeZoneSchema.default('UTC'),
  // One message per CVE when several watches alert it here at once. Ignored by webhooks.
  groupAlerts: z.boolean().default(true),
  // Default message text for watches that link the channel without one of their own.
  template: templateSchema,
  // Text of the weekly check-in; null is the built-in style.
  checkinTemplate: checkinTemplateText.default(null),
})

export const channelPatchSchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  heartbeat: z.boolean().optional(),
  heartbeatDay: weekdaySchema.optional(),
  heartbeatHour: hourSchema.optional(),
  heartbeatTimeZone: timeZoneSchema.optional(),
  groupAlerts: z.boolean().optional(),
  // Null or blank removes the default text. No default here: a patch that leaves it out
  // (the switches, the check-in time) must keep the stored text.
  template: templateText.optional(),
  checkinTemplate: checkinTemplateText.optional(),
  enable: z.literal(true).optional(),
})

// A channel's settings and texts through API v1 and MCP. The channel itself (its URL or
// chat) is made in the web app, and turning a disabled channel back on stays there too.
export const channelUpdateSchema = channelPatchSchema.omit({ enable: true })
export type ChannelUpdate = z.output<typeof channelUpdateSchema>

// A test message to a channel: an unsaved text to check, or a watch whose text to use, on
// one of the sample alerts (a critical KEV entry when left out).
export const channelTestSchema = z.object({
  template: templateSchema.optional(),
  watchId: z.uuid().optional(),
  sample: z.enum(templateSampleIds).optional(),
})

// A test check-in: an unsaved text to check (the stored one when left out) on one of the
// sample weeks, or the channel's real numbers when `sample` is left out.
export const checkinTestSchema = z.object({
  template: checkinTemplateText.optional(),
  sample: z.enum(checkinSampleIds).optional(),
})

export const telegramLinkSchema = z.object({
  name: z.string().trim().min(1).max(80),
  group: z.boolean().default(false),
})

// Empty query values ("?minCvss=") mean "not set", not zero.
const blank = (v: unknown) => (v === '' || v === null ? undefined : v)
const queryNumber = (min: number, max: number) => z.preprocess(blank, z.coerce.number().min(min).max(max).optional())
// A repeated query parameter (`product=a&product=b`); one value arrives as a string.
const queryList = (max: number, count: number) => z.preprocess(
  v => (v === undefined || v === null ? undefined : (Array.isArray(v) ? v : [v]).filter(x => x !== '')),
  z.array(z.string().trim().max(max)).max(count).optional(),
)
const queryDate = z.preprocess(blank, z.iso.date().optional())

export const cveSearchSchema = z.object({
  q: z.string().trim().max(100).optional(),
  severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']).optional(),
  minCvss: queryNumber(0, 10),
  maxCvss: queryNumber(0, 10),
  unscored: z.enum(['1']).optional(),
  minEpss: queryNumber(0, 100),
  within: z.enum(['24h', '7d', '30d', '90d', '1y']).optional(),
  from: queryDate,
  to: queryDate,
  vendor: queryList(100, 10),
  product: queryList(100, 10),
  cwe: z.preprocess(blank, z.string().trim().regex(/^(cwe-)?\d{1,5}$/i).optional()),
  kev: z.enum(['1']).optional(),
  ransomware: z.enum(['1']).optional(),
  sort: z.enum(cveSorts).optional(),
  page: z.coerce.number().int().min(1).max(feedMaxPage).default(1),
})

// The KEV list is the feed with the KEV filter fixed on.
export const kevListSchema = cveSearchSchema.omit({ kev: true })

// The public product catalog list and a vendor's products.
export const catalogListSchema = z.object({
  q: z.preprocess(blank, z.string().trim().max(100).optional()),
  sort: z.enum(catalogSorts).default('cves'),
  page: z.coerce.number().int().min(1).max(feedMaxPage).default(1),
})

// One catalog product's CVEs: the feed's paging and sort, nothing else.
export const catalogCvesSchema = z.object({
  sort: z.enum(cveSorts).optional(),
  page: z.coerce.number().int().min(1).max(feedMaxPage).default(1),
})

export const catalogSlugSchema = z.string().regex(/^[a-z0-9][a-z0-9-]{0,80}$/)

// Suggestions for the vendor and product filter fields.
export const productSuggestSchema = z.object({
  field: z.enum(['vendor', 'product']).default('product'),
  q: z.string().trim().min(2).max(100),
  vendor: queryList(100, 10),
})

// The statistics page takes the feed's filters, but its period is one of a fixed set
// so every chart has a sensible bucket size.
export const statsQuerySchema = cveSearchSchema.omit({ page: true, sort: true, from: true, to: true, within: true }).extend({
  within: z.enum(['7d', '30d', '90d', '1y']).default('30d'),
})

// Sign-in and confirmation of a passphrase account. Words are checked against the
// BIP39 list on the server; this only bounds the size.
export const passphraseSchema = z.object({
  phrase: z.string().max(400),
})

// A new API token. `write` brings `read` along (normalizeScopes). No expiry means the
// token lives until it is revoked.
export const tokenInputSchema = z.object({
  name: z.string().trim().min(1).max(60),
  scopes: z.array(z.enum(tokenScopes)).min(1).max(2),
  expiresInDays: z.number().int().min(1).max(730).nullable().default(null),
})
export type TokenInput = z.infer<typeof tokenInputSchema>

export const teamInputSchema = z.object({
  name: z.string().trim().min(1).max(teamNameMax),
})

export const memberRoleSchema = z.object({ role: z.enum(assignableRoles) })

export const inviteInputSchema = z.object({ role: z.enum(assignableRoles) })

export const transferInputSchema = z.object({ userId: z.uuid() })

export const userNameMax = 64

// The name others see in a team, in invites and in the account menu.
export const accountInputSchema = z.object({
  name: z.string().trim().min(1).max(userNameMax),
})

// Admin: move a user to another plan, by hand until billing exists.
export const planInputSchema = z.object({ plan: z.enum(plans) })
