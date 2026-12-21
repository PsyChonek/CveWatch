import { sql } from 'drizzle-orm'
import {
  boolean, date, index, integer, jsonb, pgEnum, pgTable, primaryKey, real, text, timestamp, uniqueIndex, uuid,
} from 'drizzle-orm/pg-core'
import type { AlertEvent } from '../../shared/alert-event'
import type { InventoryKind } from '../../shared/catalog'
import type { ConditionMatch, ConditionNode, VerdictValue } from '../../shared/conditions'
import { cveChangeFields } from '../../shared/cve-changes'
import type { InsightFields } from '../../shared/insight'
import type { WatchProfile } from '../../shared/profile'
import { watchModes } from '../../shared/schedule'
import { triageStatuses } from '../../shared/triage'
import type { Feedback } from '../../shared/triage'
import { teamRoles } from '../../shared/teams'
import { aiTriageModes } from '../../shared/types'
import type { AffectedEntry, CveCredit, CveReference, Ecosystem, PackageRef, WatchFilters, WatchRule } from '../../shared/types'

const id = () => uuid('id').primaryKey().default(sql`gen_random_uuid()`)
const createdAt = () => timestamp('created_at', { withTimezone: true }).notNull().defaultNow()

export const userPlan = pgEnum('user_plan', ['free', 'supporter'])

export const users = pgTable('users', {
  id: id(),
  provider: text('provider').notNull(),
  providerId: text('provider_id').notNull(),
  name: text('name').notNull(),
  // True once the user picked their own name; sign-in then stops copying the provider's.
  nameCustom: boolean('name_custom').notNull().default(false),
  avatarUrl: text('avatar_url'),
  // A GitHub account linked to an account that signs in another way (a passphrase), so
  // either works. Never the same GitHub id as another user's own GitHub sign-in.
  githubId: text('github_id'),
  createdAt: createdAt(),
  lastLoginAt: timestamp('last_login_at', { withTimezone: true }).notNull().defaultNow(),
  // Set by an admin: no sign-in, no API, no alerts until cleared. Data is kept.
  suspendedAt: timestamp('suspended_at', { withTimezone: true }),
  // Set by hand by an admin until billing exists. Read through entitlements(), never directly.
  plan: userPlan('plan').notNull().default('free'),
}, t => [uniqueIndex('users_provider_uq').on(t.provider, t.providerId), uniqueIndex('users_github_id_uq').on(t.githubId)])

// Everything a user sets up (watches, channels, API tokens) belongs to a team. A team has
// one owner, whose plan sets the team's limits; `owner_id` is that owner, and their
// membership row says `owner` too (both change together in transferOwnership). Restrict,
// so a user cannot be deleted while they still own a team.
export const teams = pgTable('teams', {
  id: id(),
  name: text('name').notNull(),
  ownerId: uuid('owner_id').notNull().references(() => users.id, { onDelete: 'restrict' }),
  createdAt: createdAt(),
}, t => [index('teams_owner_idx').on(t.ownerId)])

export const teamRole = pgEnum('team_role', teamRoles)

export const teamMembers = pgTable('team_members', {
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  role: teamRole('role').notNull(),
  createdAt: createdAt(),
}, t => [
  primaryKey({ columns: [t.teamId, t.userId] }),
  index('team_members_user_idx').on(t.userId),
  uniqueIndex('team_members_owner_uq').on(t.teamId).where(sql`${t.role} = 'owner'`),
])

// A link that lets one person join a team with a role. Only the SHA-256 of the secret is
// stored; the link is shown once, works once and expires (shared/teams.ts, inviteDays).
export const teamInvites = pgTable('team_invites', {
  id: id(),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  tokenHash: text('token_hash').notNull(),
  role: teamRole('role').notNull(),
  createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  usedAt: timestamp('used_at', { withTimezone: true }),
  usedBy: uuid('used_by').references(() => users.id, { onDelete: 'set null' }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  createdAt: createdAt(),
}, t => [
  uniqueIndex('team_invites_hash_uq').on(t.tokenHash),
  index('team_invites_team_idx').on(t.teamId),
])

export const channelType = pgEnum('channel_type', ['slack', 'discord', 'teams', 'telegram', 'webhook'])

export const channels = pgTable('channels', {
  id: id(),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  // Who created it. Kept when they leave the team (the channel is the team's).
  userId: uuid('user_id').references(() => users.id, { onDelete: 'set null' }),
  type: channelType('type').notNull(),
  name: text('name').notNull(),
  // AES-GCM encrypted JSON (webhook URL, Telegram chat id, signing secret).
  secret: text('secret').notNull(),
  // Non-secret hint shown in the UI, e.g. "hooks.slack.com/...a1b2".
  hint: text('hint').notNull(),
  heartbeat: boolean('heartbeat').notNull().default(false),
  // When the weekly check-in goes out: ISO weekday (1 is Monday), hour and IANA time zone
  // (shared/schedule.ts). The defaults keep the old fixed Monday 08:00 UTC.
  heartbeatDay: integer('heartbeat_day').notNull().default(1),
  heartbeatHour: integer('heartbeat_hour').notNull().default(8),
  heartbeatTimeZone: text('heartbeat_time_zone').notNull().default('UTC'),
  lastHeartbeatAt: timestamp('last_heartbeat_at', { withTimezone: true }),
  // Text of the weekly check-in (shared/checkin.ts). Null is the plain built-in style.
  checkinTemplate: text('checkin_template'),
  // Default message text with {{placeholders}} (shared/template.ts) for every watch that
  // links the channel without a template of its own. Null keeps the built-in text.
  template: text('template'),
  // When several watches alert the same CVE to this channel in one send, one message
  // carries them all. Webhooks always get one item per alert.
  groupAlerts: boolean('group_alerts').notNull().default(true),
  consecutiveFailures: integer('consecutive_failures').notNull().default(0),
  lastSuccessAt: timestamp('last_success_at', { withTimezone: true }),
  lastErrorAt: timestamp('last_error_at', { withTimezone: true }),
  lastError: text('last_error'),
  disabledAt: timestamp('disabled_at', { withTimezone: true }),
  createdAt: createdAt(),
}, t => [index('channels_user_idx').on(t.userId), index('channels_team_idx').on(t.teamId)])

export const watchMode = pgEnum('watch_mode', watchModes)
export const aiTriage = pgEnum('ai_triage', aiTriageModes)

export const watches = pgTable('watches', {
  id: id(),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  // Who created it. Kept when they leave the team (the watch is the team's).
  userId: uuid('user_id').references(() => users.id, { onDelete: 'set null' }),
  name: text('name').notNull(),
  // A name the user (or their AI agent) picks to find the watch again, for example
  // "stack:api-prod". Unique per team; MCP upsert_watch creates or updates by it.
  key: text('key'),
  enabled: boolean('enabled').notNull().default(true),
  rules: jsonb('rules').$type<WatchRule[]>().notNull(),
  filters: jsonb('filters').$type<WatchFilters>().notNull(),
  // Exposure facts the verdict rules read (shared/profile.ts). Plain jsonb like rules and
  // filters, since the dispatcher needs all three on every run; empty means nothing is known.
  profile: jsonb('profile').$type<WatchProfile>().notNull().default({}),
  // What happens to alerts the verdict calls not relevant (shared/types.ts, aiTriageModes).
  aiTriage: aiTriage('ai_triage').notNull().default('label'),
  mode: watchMode('mode').notNull().default('instant'),
  // When the digest goes out (shared/schedule.ts): the hour in `digestTimeZone`, and for a
  // weekly watch also the ISO weekday (1 is Monday). An instant watch uses the hour for the
  // alerts the relevance check moves to its digest.
  digestHour: integer('digest_hour').notNull().default(7),
  digestDay: integer('digest_day').notNull().default(1),
  digestTimeZone: text('digest_time_zone').notNull().default('UTC'),
  lastDigestAt: timestamp('last_digest_at', { withTimezone: true }),
  createdAt: createdAt(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [
  index('watches_user_idx').on(t.userId),
  index('watches_team_idx').on(t.teamId),
  uniqueIndex('watches_team_key_uq').on(t.teamId, t.key).where(sql`${t.key} is not null`),
])

export const watchChannels = pgTable('watch_channels', {
  watchId: uuid('watch_id').notNull().references(() => watches.id, { onDelete: 'cascade' }),
  channelId: uuid('channel_id').notNull().references(() => channels.id, { onDelete: 'cascade' }),
  // Route: which of the watch's alerts this channel gets (conditions and groups, see shared/conditions.ts).
  // Empty sends everything. A list that fails validation also sends everything.
  conditions: jsonb('conditions').$type<ConditionNode[]>().notNull().default([]),
  // "all": every entry has to hold. "any": one is enough. "none": none may hold.
  match: text('match').$type<ConditionMatch>().notNull().default('all'),
  // Text body with {{placeholders}} (shared/template.ts). Null uses the built-in text.
  template: text('template'),
}, t => [primaryKey({ columns: [t.watchId, t.channelId] })])

export const cves = pgTable('cves', {
  id: text('id').primaryKey(),
  state: text('state').notNull(),
  title: text('title'),
  description: text('description').notNull().default(''),
  assigner: text('assigner'),
  publishedAt: timestamp('published_at', { withTimezone: true }),
  updatedAt: timestamp('updated_at', { withTimezone: true }),
  cvssScore: real('cvss_score'),
  cvssSeverity: text('cvss_severity'),
  cvssVector: text('cvss_vector'),
  // Base metrics of cvss_vector, one letter each, for filters and routes. Null when
  // the vector is missing or the metric does not exist in its version: `at` is v4
  // only, `scope` is v3 only. See cvssColumns in shared/cvss.ts.
  cvssAv: text('cvss_av'),
  cvssAc: text('cvss_ac'),
  cvssAt: text('cvss_at'),
  cvssPr: text('cvss_pr'),
  cvssUi: text('cvss_ui'),
  cvssScope: text('cvss_scope'),
  cwes: text('cwes').array().notNull().default(sql`'{}'::text[]`),
  affected: jsonb('affected').$type<AffectedEntry[]>().notNull().default([]),
  cpes: text('cpes').array().notNull().default(sql`'{}'::text[]`),
  packages: jsonb('packages').$type<PackageRef[]>().notNull().default([]),
  // Packages from GitHub advisories, kept apart so a CVE record update does not drop them.
  ghsaPackages: jsonb('ghsa_packages').$type<PackageRef[]>().notNull().default([]),
  references: jsonb('references').$type<CveReference[]>().notNull().default([]),
  credits: jsonb('credits').$type<CveCredit[]>().notNull().default([]),
  // Lower-cased text the matcher and the SQL prefilter search in.
  haystack: text('haystack').notNull().default(''),
  kevAddedAt: date('kev_added_at'),
  kevDueDate: date('kev_due_date'),
  kevRansomware: boolean('kev_ransomware'),
  epss: real('epss'),
  epssPercentile: real('epss_percentile'),
  ghsaIds: text('ghsa_ids').array().notNull().default(sql`'{}'::text[]`),
  ingestedAt: timestamp('ingested_at', { withTimezone: true }).notNull().defaultNow(),
  // Catalog keys ("vendor|product", see shared/catalog.ts) of the affected entries,
  // computed by the database (cvewatch_product_keys, migration 0016) so it can never drift
  // from `affected`. The product pages find their CVEs through its GIN index.
  productKeys: text('product_keys').array().notNull().generatedAlwaysAs(sql`cvewatch_product_keys(affected)`),
}, t => [
  index('cves_published_idx').on(t.publishedAt),
  index('cves_product_keys_idx').using('gin', t.productKeys),
  index('cves_updated_idx').on(t.updatedAt),
  index('cves_haystack_trgm_idx').using('gin', sql`${t.haystack} gin_trgm_ops`),
  // The insight task looks for KEV entries added lately (server/utils/insight.ts).
  index('cves_kev_added_idx').on(t.kevAddedAt).where(sql`${t.kevAddedAt} is not null`),
])

// The public product catalog: one row per catalog key, rebuilt from cves by the
// maintenance:catalog task (server/utils/catalog.ts). The counts are a snapshot of that
// run; a product page lists its CVEs live through cves.product_keys. A slug is kept once
// given, and a product whose CVEs are all gone keeps its row with zero counts, so links
// stay valid. Public data only.
export const products = pgTable('products', {
  id: id(),
  key: text('key').notNull(),
  slug: text('slug').notNull(),
  // Empty for products without a vendor; vendor pages group by it.
  vendorSlug: text('vendor_slug').notNull(),
  // The most common spelling in the records, for display.
  vendor: text('vendor').notNull(),
  product: text('product').notNull(),
  cveCount: integer('cve_count').notNull().default(0),
  kevCount: integer('kev_count').notNull().default(0),
  criticalCount: integer('critical_count').notNull().default(0),
  highCount: integer('high_count').notNull().default(0),
  latestAt: timestamp('latest_at', { withTimezone: true }),
  createdAt: createdAt(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [
  uniqueIndex('products_key_uq').on(t.key),
  uniqueIndex('products_slug_uq').on(t.slug),
  index('products_vendor_slug_idx').on(t.vendorSlug, t.cveCount),
  index('products_cve_count_idx').on(t.cveCount),
  index('products_key_trgm_idx').using('gin', sql`${t.key} gin_trgm_ops`),
])

// What a team runs: products from the catalog and ecosystem packages, with the versions
// in use. The watch form suggests rules from it and the condition rows suggest its
// product names. Belongs to the team like watches; `user_id` only records who added it.
export const inventoryItems = pgTable('inventory_items', {
  id: id(),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  userId: uuid('user_id').references(() => users.id, { onDelete: 'set null' }),
  kind: text('kind').$type<InventoryKind>().notNull(),
  // shared/catalog.ts inventoryKey: "product:vendor|product" or "npm:lodash".
  key: text('key').notNull(),
  // Product items: vendor and product as shown. Package items: empty vendor, the package name.
  vendor: text('vendor').notNull().default(''),
  product: text('product').notNull(),
  ecosystem: text('ecosystem').$type<Ecosystem>(),
  versions: text('versions').array().notNull().default(sql`'{}'::text[]`),
  note: text('note'),
  createdAt: createdAt(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [
  uniqueIndex('inventory_items_team_key_uq').on(t.teamId, t.key),
])

// What the language model made of one CVE's text (shared/insight.ts), once for all users.
// Valid while the hash of the title and description and the prompt version still match;
// a row is replaced in place when either changes, so `created_at` is the last computation.
// No row means no insight, and a failed or invalid model answer leaves no row.
export const cveInsights = pgTable('cve_insights', {
  cveId: text('cve_id').primaryKey().references(() => cves.id, { onDelete: 'cascade' }),
  // SHA-256 (hex) of title, a newline and the description, as the database computes it too.
  descriptionHash: text('description_hash').notNull(),
  model: text('model').notNull(),
  promptVersion: integer('prompt_version').notNull(),
  fields: jsonb('fields').$type<InsightFields>().notNull(),
  // The text and the CVSS vector disagree on how far away the attacker can be.
  conflict: boolean('conflict').notNull().default(false),
  inputTokens: integer('input_tokens').notNull().default(0),
  outputTokens: integer('output_tokens').notNull().default(0),
  createdAt: createdAt(),
}, t => [index('cve_insights_created_idx').on(t.createdAt)])

// Notable moves of a CVE's scores (shared/cve-changes.ts): EPSS crossing 10, 50 or 90
// percent between two daily score files, and CVSS score changes in a record update.
// A few rows per CVE at most, so it is never pruned; it goes with its CVE.
export const cveChanges = pgTable('cve_changes', {
  id: id(),
  cveId: text('cve_id').notNull().references(() => cves.id, { onDelete: 'cascade' }),
  field: text('field', { enum: cveChangeFields }).notNull(),
  fromValue: real('from_value'),
  toValue: real('to_value'),
  changedAt: timestamp('changed_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [index('cve_changes_cve_changed_idx').on(t.cveId, t.changedAt)])

export const releases = pgTable('releases', {
  id: id(),
  repo: text('repo').notNull(),
  tag: text('tag').notNull(),
  title: text('title').notNull(),
  url: text('url').notNull(),
  publishedAt: timestamp('published_at', { withTimezone: true }).notNull(),
  cveIds: text('cve_ids').array().notNull().default(sql`'{}'::text[]`),
  summary: text('summary').notNull().default(''),
  ingestedAt: timestamp('ingested_at', { withTimezone: true }).notNull().defaultNow(),
}, t => [uniqueIndex('releases_repo_tag_uq').on(t.repo, t.tag)])

export const alertKind = pgEnum('alert_kind', ['cve', 'kev', 'release'])
export const triageStatus = pgEnum('triage_status', triageStatuses)

// One alert per watch and subject: a CVE notifies once when it first matches,
// once more when CISA adds it to KEV, and a release notifies once per tag.
export const alerts = pgTable('alerts', {
  id: id(),
  watchId: uuid('watch_id').notNull().references(() => watches.id, { onDelete: 'cascade' }),
  kind: alertKind('kind').notNull(),
  subjectKey: text('subject_key').notNull(),
  cveId: text('cve_id'),
  releaseId: uuid('release_id').references(() => releases.id, { onDelete: 'cascade' }),
  matchedBy: text('matched_by').notNull(),
  // Why the alert came (shared/alert-event.ts). Null on alerts from before it was stored.
  event: text('event').$type<AlertEvent>(),
  digest: boolean('digest').notNull().default(false),
  digestSentAt: timestamp('digest_sent_at', { withTimezone: true }),
  // The relevance check (shared/triage.ts). `none` means the watch has it off or the alert
  // is a release; `pending` waits for the CVE's insight (the triage task, at most 10
  // minutes); `timed_out` went out without a verdict because the check broke or took too long.
  triageStatus: triageStatus('triage_status').notNull().default('none'),
  // The watch's verdict on the CVE and why (shared/verdict.ts). The reason is kept as English
  // text for webhooks and as a key with params for the app to translate. Null until known.
  verdict: text('verdict').$type<VerdictValue>(),
  verdictRule: text('verdict_rule'),
  verdictFacts: text('verdict_facts').array().notNull().default(sql`'{}'::text[]`),
  verdictReason: text('verdict_reason'),
  verdictReasonKey: text('verdict_reason_key'),
  verdictReasonParams: jsonb('verdict_reason_params').$type<Record<string, string | number>>(),
  // What the owner says about the verdict: a label for later training, nothing more.
  feedback: text('feedback').$type<Feedback>(),
  feedbackAt: timestamp('feedback_at', { withTimezone: true }),
  createdAt: createdAt(),
}, t => [
  uniqueIndex('alerts_watch_subject_uq').on(t.watchId, t.kind, t.subjectKey),
  index('alerts_created_idx').on(t.createdAt),
  // The triage task looks for what is waiting; almost every row is not.
  index('alerts_pending_idx').on(t.createdAt).where(sql`${t.triageStatus} = 'pending'`),
])

export const deliveryStatus = pgEnum('delivery_status', ['pending', 'sent', 'failed'])

export const deliveries = pgTable('deliveries', {
  id: id(),
  alertId: uuid('alert_id').notNull().references(() => alerts.id, { onDelete: 'cascade' }),
  channelId: uuid('channel_id').notNull().references(() => channels.id, { onDelete: 'cascade' }),
  status: deliveryStatus('status').notNull().default('pending'),
  // Set when this delivery comes later than its alert for a reason of its own (an EPSS rise
  // that opened the channel); the message then says that instead of the alert's event.
  event: text('event').$type<AlertEvent>(),
  attempts: integer('attempts').notNull().default(0),
  nextAttemptAt: timestamp('next_attempt_at', { withTimezone: true }).notNull().defaultNow(),
  lastError: text('last_error'),
  sentAt: timestamp('sent_at', { withTimezone: true }),
  createdAt: createdAt(),
}, t => [
  uniqueIndex('deliveries_alert_channel_uq').on(t.alertId, t.channelId),
  index('deliveries_pending_idx').on(t.status, t.nextAttemptAt),
])

export const sources = pgTable('sources', {
  name: text('name').primaryKey(),
  cursor: text('cursor'),
  lastRunAt: timestamp('last_run_at', { withTimezone: true }),
  lastSuccessAt: timestamp('last_success_at', { withTimezone: true }),
  lastError: text('last_error'),
  lastErrorAt: timestamp('last_error_at', { withTimezone: true }),
  itemsLastRun: integer('items_last_run').notNull().default(0),
  staleAlertedAt: timestamp('stale_alerted_at', { withTimezone: true }),
})

// Names researchers and the press give to vulnerabilities (NemesIIS, Log4Shell), from
// the Named Vulnerabilities Dataset (CC BY-SA 4.0). Replaced in full on every import.
// No foreign key: a name can point at a CVE this database does not store.
export const vulnNames = pgTable('vuln_names', {
  cveId: text('cve_id').notNull(),
  name: text('name').notNull(),
  // Lower-case letters and digits only, so "nemes iis" finds "NemesIIS".
  key: text('key').notNull(),
}, t => [
  primaryKey({ columns: [t.cveId, t.name] }),
  index('vuln_names_key_idx').on(t.key),
])

// One row per ingest run, for the per-source history on the status page. The error
// text stays on `sources`; this table only says whether a run worked. Pruned after 30 days.
export const sourceRuns = pgTable('source_runs', {
  id: id(),
  source: text('source').notNull(),
  startedAt: timestamp('started_at', { withTimezone: true }).notNull(),
  ok: boolean('ok').notNull(),
  items: integer('items').notNull().default(0),
  durationMs: integer('duration_ms').notNull(),
}, t => [index('source_runs_source_started_idx').on(t.source, t.startedAt)])

// One row per scheduled task run, for the admin task log. Pruned after 30 days.
export const jobRuns = pgTable('job_runs', {
  id: id(),
  job: text('job').notNull(),
  startedAt: timestamp('started_at', { withTimezone: true }).notNull(),
  durationMs: integer('duration_ms').notNull(),
  ok: boolean('ok').notNull(),
  error: text('error'),
}, t => [
  index('job_runs_job_started_idx').on(t.job, t.startedAt),
  index('job_runs_started_idx').on(t.startedAt),
])

// API traffic, aggregated per UTC hour and normalized route (ids replaced by
// placeholders), so it never holds a user id or a URL a user typed. Pruned after 90 days.
export const apiUsage = pgTable('api_usage', {
  hour: timestamp('hour', { withTimezone: true }).notNull(),
  method: text('method').notNull(),
  route: text('route').notNull(),
  status: integer('status').notNull(),
  requests: integer('requests').notNull().default(0),
  totalMs: integer('total_ms').notNull().default(0),
  maxMs: integer('max_ms').notNull().default(0),
}, t => [primaryKey({ columns: [t.hour, t.method, t.route, t.status] })])

// Per user and UTC day, one row per metric. `requests` is every signed-in API request
// (with `errors` for the failed ones). Rows with `reads`, `heavy` or `writes` are fair-use
// counters from before teams (now in team_api_usage) and age out with the 90-day prune.
// Deleted with the account.
export const userApiUsage = pgTable('user_api_usage', {
  day: date('day').notNull(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  metric: text('metric').notNull().default('requests'),
  requests: integer('requests').notNull().default(0),
  errors: integer('errors').notNull().default(0),
}, t => [
  primaryKey({ columns: [t.day, t.userId, t.metric] }),
  index('user_api_usage_user_idx').on(t.userId),
])

// Fair-use counters of bearer-token API and MCP calls, per team, UTC day and class
// (`reads`, `heavy`, `writes`): the limits belong to the team's plan, so the count does
// too. Pruned after 90 days.
export const teamApiUsage = pgTable('team_api_usage', {
  day: date('day').notNull(),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  metric: text('metric').notNull(),
  requests: integer('requests').notNull().default(0),
}, t => [primaryKey({ columns: [t.day, t.teamId, t.metric] })])

// Personal access tokens for /api/v1 and /mcp. Only the SHA-256 of the secret is stored
// (the secret is 32 random bytes, so a plain hash is enough); the value is shown once,
// at creation. `prefix` is the first characters of the token, so a list can tell them apart.
// A token acts as its user in one team, with at most that user's current role there.
export const apiTokens = pgTable('api_tokens', {
  id: id(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  prefix: text('prefix').notNull(),
  tokenHash: text('token_hash').notNull(),
  scopes: text('scopes').array().notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
  createdAt: createdAt(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
}, t => [
  uniqueIndex('api_tokens_hash_uq').on(t.tokenHash),
  index('api_tokens_user_idx').on(t.userId),
  index('api_tokens_team_idx').on(t.teamId),
])

export const telegramLinks = pgTable('telegram_links', {
  code: text('code').primaryKey(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  teamId: uuid('team_id').notNull().references(() => teams.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  usedAt: timestamp('used_at', { withTimezone: true }),
})
