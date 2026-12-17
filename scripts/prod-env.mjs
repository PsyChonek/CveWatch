#!/usr/bin/env node
// Production .env, sourced from Bitwarden. Every key in deploy/.env.example can
// be set by a CVEWATCH__<KEY> secret in the shared project; unset keys keep the
// template value.
//
//   node scripts/prod-env.mjs init     create the generated secrets that are missing
//   node scripts/prod-env.mjs check    list which keys are set (names only)
//   node scripts/prod-env.mjs render | ssh vazy@<vm> 'umask 077; cd apps/cvewatch && cat > .env.new \
//     && grep -q ^NUXT_APP_SECRET=. .env.new && mv .env.new .env || { rm -f .env.new; exit 1; }'
//   (a plain `cat > .env` truncates the live file even when render fails)
//
// render prints secret values: always pipe it, never run it in a terminal.
// Needs bws on PATH with BWS_ACCESS_TOKEN and BWS_PROJECT_ID set.
import { execFileSync, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'

const PREFIX = 'CVEWATCH__'
const TEMPLATE = new URL('../deploy/.env.example', import.meta.url)

// Random values nobody needs to know, created once. NUXT_ENCRYPTION_KEY must
// never change afterwards: it makes every stored channel secret unreadable.
const GENERATED = {
  POSTGRES_PASSWORD: () => randomBytes(24).toString('hex'),
  NUXT_APP_SECRET: () => randomBytes(32).toString('base64'),
  NUXT_ENCRYPTION_KEY: () => randomBytes(32).toString('base64'),
}
// Error reporting is not optional in production: users do not report bugs, they leave.
// NUXT_ANTHROPIC_API_KEY (the relevance check) is optional on purpose: unset means off.
const REQUIRED = [...Object.keys(GENERATED), 'NUXT_ADMIN_USERS', 'NUXT_PUBLIC_SENTRY_DSN']
// Optional sign-in providers: each pair is all set or all empty.
const LOGIN_PAIRS = [
  ['NUXT_OAUTH_GITHUB_CLIENT_ID', 'NUXT_OAUTH_GITHUB_CLIENT_SECRET'],
]

const projectId = process.env.BWS_PROJECT_ID
if (!projectId) fail('BWS_PROJECT_ID is not set')

const command = process.argv[2]
if (command === 'init') init()
else if (command === 'check') check()
else if (command === 'render') render()
else fail('usage: node scripts/prod-env.mjs <init|check|render>')

function fail(message) {
  console.error(`prod-env: ${message}`)
  process.exit(1)
}

function secrets() {
  const out = execFileSync('bws', ['secret', 'list', projectId, '--output', 'json'], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  })
  const values = new Map()
  for (const { key, value } of JSON.parse(out)) {
    if (key.startsWith(PREFIX)) values.set(key.slice(PREFIX.length), value)
  }
  return values
}

function template() {
  return readFileSync(TEMPLATE, 'utf8')
}

function templateKeys() {
  return [...template().matchAll(/^([A-Z0-9_]+)=/gm)].map(match => match[1])
}

function init() {
  const existing = secrets()
  for (const [key, generate] of Object.entries(GENERATED)) {
    if (existing.has(key)) {
      console.log(`${PREFIX}${key}: exists, kept`)
      continue
    }
    // Value after --, output discarded: a failed create must not echo it back.
    const result = spawnSync(
      'bws',
      ['secret', 'create', '-o', 'none', '--note', 'CVEWatch production', '--', `${PREFIX}${key}`, generate(), projectId],
      { stdio: 'ignore' },
    )
    if (result.status !== 0) fail(`could not create ${PREFIX}${key}`)
    console.log(`${PREFIX}${key}: created`)
  }
  check()
}

function check() {
  const values = secrets()
  const width = Math.max(...templateKeys().map(key => key.length))
  for (const key of templateKeys()) {
    console.log(`${key.padEnd(width)}  ${values.get(key) ? 'set' : 'template default'}`)
  }
  const problems = missing(values)
  if (problems.length) {
    console.log(`\nNot ready:\n${problems.map(problem => `  - ${problem}`).join('\n')}`)
    process.exitCode = 1
  }
}

function missing(values) {
  const problems = REQUIRED.filter(key => !values.get(key)).map(key => `${PREFIX}${key}`)
  // OAuth is optional now that passphrase sign-in always works, but half a pair is a
  // typo that would hide the button without saying why.
  for (const pair of LOGIN_PAIRS) {
    const set = pair.filter(key => values.get(key))
    if (set.length && set.length < pair.length) {
      problems.push(`${pair.filter(key => !values.get(key)).map(key => PREFIX + key).join(', ')} (the other half of the pair is set)`)
    }
  }
  return problems
}

function render() {
  if (process.stdout.isTTY) fail('render prints secrets; pipe it to the server instead')
  const values = secrets()
  const problems = missing(values)
  if (problems.length) fail(`not ready, run check: ${problems.join(', ')}`)
  const filled = template().replace(/^([A-Z0-9_]+)=(.*)$/gm, (line, key) =>
    values.has(key) ? `${key}=${values.get(key)}` : line,
  )
  process.stdout.write(filled)
}
