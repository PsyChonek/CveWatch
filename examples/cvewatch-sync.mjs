#!/usr/bin/env node
// Keeps one CveWatch watch in step with the lockfiles of the repository it runs in.
//
//   CVEWATCH_TOKEN=cvw_... node cvewatch-sync.mjs [--dry-run]
//
// It reads .cvewatch.json (or the file named by CVEWATCH_CONFIG), builds `package` rules
// from the direct dependencies of the lockfiles, and creates or updates the watch that
// has the same `key`. The REST API v1 has no upsert route, so it lists the watches, then
// POSTs a new one or PUTs the one it found. Only package names, exact versions and the
// facts of the config file are sent. With --dry-run nothing is called: the body is printed.
//
// .cvewatch.json
//   key         required, for example "stack:shop-api". The watch is found again by it.
//   name        display name, defaults to the key or the name the watch already has
//   lockfiles   defaults to the supported files found in the working directory:
//               package-lock.json (needs package.json next to it), pnpm-lock.yaml (v9),
//               go.mod, requirements.txt (pinned with ==)
//   includeDev  also take devDependencies (npm), default false
//   ignore      package names to skip; a trailing "/" skips a whole scope ("@acme/")
//   extraRules  rules added as they are, for infrastructure (keyword, product, repo)
//   profile     exposure facts. null forgets a fact, facts left out keep their value
//   filters     partial watch filters, for example { "minCvss": 7 }, or conditions with
//               groups: { "conditions": [{ "match": "any", "conditions": [...] }] }
//   aiTriage    off | label | downgrade | suppress. Left out keeps the watch's mode
//   channels    channel ids. Left out keeps the watch's current links
//
// The token needs the write scope and is read only from the environment.
import { existsSync, readFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

const apiBase = (process.env.CVEWATCH_URL || 'https://cve.vazac.dev').replace(/\/+$/, '')
const token = process.env.CVEWATCH_TOKEN
const dryRun = process.argv.includes('--dry-run')

const maxRules = 100
const maxVersions = 20
const keyPattern = /^[a-z0-9][a-z0-9:._-]{0,63}$/
const knownLockfiles = ['package-lock.json', 'pnpm-lock.yaml', 'go.mod', 'requirements.txt']

// The filters a watch body must hold in full; the vector filters default to false,
// kevBypass and includeUnscoredEpss to true, the watch's own conditions to none.
const defaultFilters = {
  minCvss: null,
  includeUnscored: true,
  kevOnly: false,
  minEpss: null,
  exclude: [],
  notifyKev: true,
  notifyReleases: true,
  networkOnly: false,
  noPrivileges: false,
  noUserInteraction: false,
  kevBypass: true,
  includeUnscoredEpss: true,
  conditions: [],
  match: 'all',
}

function fail(message, code = 1) {
  console.error(`cvewatch-sync: ${message}`)
  process.exit(code)
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  }
  catch {
    return fail(`${file} is missing or not valid JSON`)
  }
}

// What a lockfile says about a version: internal (a link, a workspace, a git URL), exact,
// or something else (a range, a tag, nothing), which we never send.
function versionKind(version) {
  if (/^(link|file|workspace|portal|patch|git|git\+\w+|github|https?):/.test(version ?? '') || /^\.{1,2}\//.test(version ?? '')) return 'internal'
  return /^v?\d+(\.\d+)*(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(version ?? '') ? 'exact' : 'other'
}

function npmFromPackageLock(file, includeDev) {
  const lock = readJson(file)
  if (!lock.packages) fail(`${file}: lockfileVersion 2 or 3 is required`)
  const pkg = readJson(join(dirname(file), 'package.json'))
  const direct = { ...pkg.dependencies, ...(includeDev ? pkg.devDependencies : {}) }
  return Object.entries(direct).flatMap(([name, spec]) => {
    const entry = lock.packages[`node_modules/${name}`]
    if (entry?.link || versionKind(spec) === 'internal') return []
    return [{ ecosystem: 'npm', name, version: entry?.version }]
  })
}

// Reads the root importer of a pnpm v9 lockfile line by line, so no YAML parser is needed.
function npmFromPnpmLock(file, includeDev) {
  const lines = readFileSync(file, 'utf8').split(/\r?\n/)
  if (!/^lockfileVersion: '?9\./.test(lines[0] ?? '')) fail(`${file}: only pnpm lockfile version 9 is supported`)
  const wanted = new Set(includeDev ? ['dependencies', 'devDependencies'] : ['dependencies'])
  const found = []
  let area = ''
  let section = ''
  let name = ''
  for (const line of lines) {
    if (/^\S/.test(line)) {
      area = line.startsWith('importers:') ? 'importers' : ''
      continue
    }
    if (area && /^ {2}\S/.test(line)) {
      area = /^ {2}\.:\s*$/.test(line) ? 'root' : 'importers'
      section = ''
      continue
    }
    if (area !== 'root') continue
    const sectionMatch = line.match(/^ {4}(\w+):\s*$/)
    if (sectionMatch) section = sectionMatch[1]
    else if (wanted.has(section) && /^ {6}\S/.test(line)) name = line.trim().replace(/:$/, '').replace(/^'(.*)'$/, '$1')
    else if (wanted.has(section) && /^ {8}version: /.test(line)) found.push({ ecosystem: 'npm', name, version: line.trim().slice(9).replace(/\(.*$/, '') })
  }
  return found
}

function goFromGoMod(file) {
  const found = []
  let inBlock = false
  for (const raw of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.trim()
    if (/^require\s*\($/.test(line)) inBlock = true
    else if (inBlock && line === ')') inBlock = false
    else if (!line.startsWith('//') && !line.includes('// indirect')) {
      const entry = inBlock ? line : line.startsWith('require ') ? line.slice(8).trim() : ''
      const [name, version] = entry.split('//')[0].trim().split(/\s+/)
      if (name && version?.startsWith('v')) found.push({ ecosystem: 'go', name, version })
    }
  }
  return found
}

function pipFromRequirements(file) {
  const found = []
  for (const raw of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const match = raw.split('#')[0].trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;]+)/)
    if (match) found.push({ ecosystem: 'pip', name: match[1], version: match[2] })
  }
  return found
}

function readInventory(config) {
  const files = config.lockfiles ?? knownLockfiles.filter(file => existsSync(file))
  if (!files.length) fail('no supported lockfile found. Name them in "lockfiles" or add extraRules')
  return files.flatMap((file) => {
    if (!existsSync(file)) fail(`${file} does not exist`)
    const kind = basename(file)
    if (kind === 'package-lock.json') return npmFromPackageLock(file, config.includeDev === true)
    if (kind === 'pnpm-lock.yaml') return npmFromPnpmLock(file, config.includeDev === true)
    if (kind === 'go.mod') return goFromGoMod(file)
    if (/^requirements.*\.txt$/.test(kind)) return pipFromRequirements(file)
    return fail(`${file}: unsupported lockfile. Supported: ${knownLockfiles.join(', ')}`)
  })
}

// One rule per package. A version list is sent only when every occurrence has an exact
// version and there are at most 20: the server drops a CVE when it excludes all listed
// versions, so a partial list could hide an alert.
function buildRules(items, config) {
  const ignore = config.ignore ?? []
  const skipped = name => ignore.some(entry => (entry.endsWith('/') ? name.startsWith(entry) : name === entry))
  const packages = new Map()
  for (const { ecosystem, name, version } of items) {
    const kind = versionKind(version)
    if (skipped(name) || kind === 'internal') continue
    const id = `${ecosystem}:${name.toLowerCase()}`
    const entry = packages.get(id) ?? { ecosystem, name, versions: new Set(), complete: true }
    if (kind === 'exact') entry.versions.add(version.replace(/^v/, ''))
    else entry.complete = false
    packages.set(id, entry)
  }
  const rules = [...packages.values()]
    .sort((a, b) => `${a.ecosystem}:${a.name}`.localeCompare(`${b.ecosystem}:${b.name}`))
    .map(({ ecosystem, name, versions, complete }) => ({
      type: 'package',
      ecosystem,
      name,
      ...(complete && versions.size > 0 && versions.size <= maxVersions ? { versions: [...versions].sort() } : {}),
    }))
  return [...rules, ...(config.extraRules ?? [])]
}

// PUT replaces a watch, so everything the config does not own is carried over from the
// listed watch. `profile` is merged fact by fact, and only sent when the config has one.
function buildBody(config, rules, existing) {
  const channelIds = config.channels ?? existing?.channelIds ?? []
  const body = {
    key: config.key,
    name: config.name ?? existing?.name ?? config.key,
    enabled: existing?.enabled ?? true,
    rules,
    filters: { ...defaultFilters, ...existing?.filters, ...config.filters },
    mode: existing?.mode ?? 'instant',
    digestHour: existing?.digestHour ?? 7,
    channelIds,
    routes: (existing?.routes ?? []).filter(route => channelIds.includes(route.channelId)),
  }
  if (config.profile) {
    const profile = { ...existing?.profile }
    for (const [fact, value] of Object.entries(config.profile)) {
      if (value === null || (Array.isArray(value) && value.length === 0)) delete profile[fact]
      else profile[fact] = value
    }
    body.profile = profile
  }
  if (config.aiTriage) body.aiTriage = config.aiTriage
  return body
}

async function api(method, path, body) {
  const response = await fetch(`${apiBase}${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    redirect: 'error',
  })
  const data = await response.json().catch(() => null)
  if (response.status === 429) fail(`fair use limit: ${data?.data?.message ?? data?.message ?? 'try again later'}`, 3)
  if (!response.ok) fail(`${method} ${path} answered ${response.status}: ${data?.message ?? data?.statusMessage ?? 'no details'}`)
  return data
}

const config = readJson(process.env.CVEWATCH_CONFIG || '.cvewatch.json')
if (typeof config.key !== 'string' || !keyPattern.test(config.key)) fail('"key" is required: 1 to 64 characters of a-z, 0-9 and : . _ - (for example stack:shop-api)')

const rules = buildRules(readInventory(config), config)
if (!rules.length) fail('the lockfiles hold no direct dependencies and there are no extraRules')
if (rules.length > maxRules) fail(`${rules.length} rules, but a watch holds at most ${maxRules}. Add names to "ignore" or list fewer lockfiles`, 2)

if (dryRun) {
  console.log(JSON.stringify(buildBody(config, rules, undefined), null, 2))
  process.exit(0)
}

if (!token) fail('CVEWATCH_TOKEN is not set')
const existing = (await api('GET', '/api/v1/watches')).find(watch => watch.key === config.key)
const body = buildBody(config, rules, existing)
if (existing) await api('PUT', `/api/v1/watches/${existing.id}`, body)
else await api('POST', '/api/v1/watches', body)
console.log(`cvewatch-sync: ${existing ? 'updated' : 'created'} ${config.key} with ${rules.length} rules`)
