import { featureInList, featureName } from './aliases'

// The exposure profile of a watch: facts about the stack that the verdict rules
// (shared/verdict.ts) read. A controlled vocabulary on purpose: an agent that invents
// a key gets a validation error instead of a profile no rule understands.
//
// Every fact has three states. Left out means unknown, and unknown never counts as
// "no": a rule that needs `untrusted_shell_access` to be false does nothing when the
// fact is missing. To add a fact: add it to `profileFacts`, to `WatchProfile`, to
// `profileFields` in validation.ts and to `storedProfile` below, then give it labels in
// both locale files (tests/unit/profile.test.ts checks all of that).

export const osNames = ['linux', 'windows', 'macos', 'bsd', 'other'] as const
export type OsName = typeof osNames[number]

export const maxModules = 50
export const maxModuleLength = 64

export interface WatchProfile {
  'internet_facing'?: boolean
  'auth.sso'?: boolean
  'auth.vpn'?: boolean
  'admin_sso_only'?: boolean
  'os'?: OsName[]
  'modules'?: string[]
  'untrusted_shell_access'?: boolean
  'untrusted_users'?: boolean
}

// What a patch may say per fact: a value sets it, null (or an empty list) forgets it.
export type ProfilePatch = { [K in keyof WatchProfile]?: WatchProfile[K] | null }

export type ProfileFactId = keyof WatchProfile

export interface ProfileFactSpec {
  id: ProfileFactId
  type: 'boolean' | 'os_list' | 'module_list'
  // English, for MCP profile_schema: what the fact means and when to set it.
  description: string
  // Locale keys (en and cs) for the label and the hint under the control.
  labelKey: string
  hintKey: string
}

const unknownNote = 'Leave it out when you do not know: unknown is never read as false.'

function fact(id: ProfileFactId, type: ProfileFactSpec['type'], description: string): ProfileFactSpec {
  const key = id.replace('.', '_')
  return { id, type, description, labelKey: `profile.fact.${key}.label`, hintKey: `profile.fact.${key}.hint` }
}

export const profileFacts: readonly ProfileFactSpec[] = [
  fact('internet_facing', 'boolean', `True when the service can be reached from the public internet, false when only from a private network. ${unknownNote}`),
  fact('auth.sso', 'boolean', `True when users sign in through single sign-on (SAML or OpenID Connect) against an identity provider. ${unknownNote}`),
  fact('auth.vpn', 'boolean', `True when the service can only be reached over a VPN. ${unknownNote}`),
  fact('admin_sso_only', 'boolean', `True when administrators can only sign in through single sign-on and there is no local admin password, so a bug that needs an admin account needs the identity provider to fail first. ${unknownNote}`),
  fact('os', 'os_list', `Operating systems the stack runs on: ${osNames.join(', ')}. Leave out or send an empty list when unknown.`),
  fact('modules', 'module_list', `Optional features, plugins or components that are switched on, for example saml, ldap, mod_rewrite or graphql, one short name each (up to ${maxModules}). A CVE that needs a feature you do not run is marked not relevant, but only when this list is given at all, so list every feature that is on. Leave out or send an empty list when unknown.`),
  fact('untrusted_shell_access', 'boolean', `True when people you do not fully trust can run commands on the host (shared hosting, CI runners for outside contributors, user shells), false when only trusted administrators can. ${unknownNote}`),
  fact('untrusted_users', 'boolean', `True when people you do not trust use the service (public sign-up, customers, anonymous visitors), false for staff-only tools. ${unknownNote}`),
]

export const profileFactIds = profileFacts.map(f => f.id)

export function profileFact(id: ProfileFactId): ProfileFactSpec {
  return profileFacts.find(f => f.id === id)!
}

// "SAML ", "mod_rewrite" and "Mod Rewrite" are one module. Capped, deduplicated, no blanks.
export function normalizeModules(modules: readonly string[]): string[] {
  const seen = new Set<string>()
  for (const module of modules) {
    const name = featureName(module).slice(0, maxModuleLength).trim()
    if (name) seen.add(name)
  }
  return [...seen].slice(0, maxModules)
}

export function uniqueOs(list: readonly OsName[]): OsName[] {
  return [...new Set(list)]
}

function isOs(value: unknown): value is OsName {
  return typeof value === 'string' && (osNames as readonly string[]).includes(value)
}

// What the database holds, read leniently: a fact that no longer fits (or was never
// known) is dropped, so a stored profile can never be the reason a verdict throws.
export function storedProfile(raw: unknown): WatchProfile {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const source = raw as Record<string, unknown>
  const out: Record<string, unknown> = {}
  for (const spec of profileFacts) {
    const value = source[spec.id]
    if (spec.type === 'boolean' && typeof value === 'boolean') out[spec.id] = value
    if (spec.type === 'os_list' && Array.isArray(value)) {
      const list = uniqueOs(value.filter(isOs))
      if (list.length) out[spec.id] = list
    }
    if (spec.type === 'module_list' && Array.isArray(value)) {
      const list = normalizeModules(value.filter((v): v is string => typeof v === 'string'))
      if (list.length) out[spec.id] = list
    }
  }
  return out as WatchProfile
}

// Applies a patch to the current profile: facts the patch leaves out keep their value,
// null or an empty list forgets one. Used by upsert_watch, which must not wipe what the
// user set in the web form.
export function mergeProfile(current: WatchProfile | undefined, patch: ProfilePatch | undefined): WatchProfile {
  const facts = new Map<string, unknown>(Object.entries(storedProfile(current)))
  for (const [id, value] of Object.entries(patch ?? {})) {
    if (value === undefined) continue
    if (value === null || (Array.isArray(value) && value.length === 0)) facts.delete(id)
    else facts.set(id, value)
  }
  return Object.fromEntries(facts) as WatchProfile
}

// How many facts the profile states, for the editor's summary line.
export function profileSize(profile: WatchProfile): number {
  return profileFacts.filter(spec => profile[spec.id] !== undefined).length
}

// A feature a CVE needs, against the modules the profile lists.
export function moduleListed(feature: string, modules: readonly string[]): boolean {
  return featureInList(feature, modules)
}
