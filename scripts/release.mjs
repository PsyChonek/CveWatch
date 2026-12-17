#!/usr/bin/env node
// Local release: verify, gate, bump, commit, tag, push, follow the deploy.
//
//   pnpm deploy:patch [--skip-checks] [--dry-run] [--no-watch] [--yes]
//
import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'

const BUMPS = ['patch', 'minor', 'major']
const RELEASE_BRANCH = 'main'
const WORKFLOW = 'deploy.yml'
const PROD_URL = 'https://cve.vazac.dev'
// Fast tiers only - format, lint, types, unit. A gate that takes ten minutes
// gets --skip-checks'd into uselessness; the slow tiers run in the workflow.
const CHECKS = [['pnpm', ['check']]]
const WATCH_POLLS = 720 // 720 * 5s = 1h, then give up rather than hang

const bump = process.argv[2]
const skipChecks = process.argv.includes('--skip-checks')
const dryRun = process.argv.includes('--dry-run')
const noWatch = process.argv.includes('--no-watch')
const assumeYes = process.argv.includes('--yes')

if (!BUMPS.includes(bump)) {
  fail(`Usage: node scripts/release.mjs <${BUMPS.join('|')}> [--skip-checks] [--dry-run] [--no-watch] [--yes]`)
}

function fail(message) {
  console.error(`\n${red('release:')} ${message}\n`)
  process.exit(1)
}

function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8' }).trim()
}

function run(command, args) {
  execFileSync(command, args, { stdio: 'inherit' })
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

const branch = git('rev-parse', '--abbrev-ref', 'HEAD')
if (branch !== RELEASE_BRANCH) fail(`releases are cut from ${RELEASE_BRANCH}, not ${branch}`)

// Anything dirty is committed on its own before the bump, so the release commit
// stays a readable version-only diff instead of hiding unrelated work.
const dirty = git('status', '--porcelain')
if (dirty) console.log(`\nUncommitted changes - committing them before the release:\n\n${dirty}\n`)

console.log('Fetching origin...')
execFileSync('git', ['fetch', '--quiet', 'origin', RELEASE_BRANCH, '--tags'], { stdio: 'inherit' })

const behind = Number(git('rev-list', '--count', `HEAD..origin/${RELEASE_BRANCH}`))
if (behind > 0) fail(`local ${RELEASE_BRANCH} is ${behind} commit(s) behind origin - pull first`)

const latest = git('tag', '--list', 'v*', '--sort=-version:refname').split('\n')[0] || 'v0.0.0'
const [major, minor, patch] = latest.replace(/^v/, '').split('.').map(Number)
if ([major, minor, patch].some(part => !Number.isInteger(part))) {
  fail(`cannot parse the latest tag: ${latest}`)
}

const next
  = bump === 'major'
    ? `${major + 1}.0.0`
    : bump === 'minor'
      ? `${major}.${minor + 1}.0`
      : `${major}.${minor}.${patch + 1}`
const tag = `v${next}`

if (git('tag', '--list', tag)) fail(`${tag} already exists`)

console.log(`Releasing ${latest} -> ${tag} (${bump})`)

// Typing the command is the confirmation. A pipe, a CI job or a wrapper that
// ate the flags is not - npm run has cut a release exactly this way.
if (!dryRun && !assumeYes && !process.stdin.isTTY) {
  fail(`refusing to release ${tag} without a terminal. Pass --yes if this is deliberate.`)
}

const manifestPath = new URL('../package.json', import.meta.url)
const manifest = readFileSync(manifestPath, 'utf8')
const versionField = /("version":\s*)"[^"]+"/
if (!versionField.test(manifest)) fail('could not find the version field in package.json')

// Before the gate: --dry-run answers "which version would this cut", and that
// answer must cost a second, not a full check run.
if (dryRun) {
  console.log(`\ndry run: would set version ${next}, commit, tag ${tag} and push to origin/${RELEASE_BRANCH}`)
  console.log(`dry run: checks not run - ${CHECKS.map(([c, a]) => [c, ...a].join(' ')).join(', ')}\n`)
  process.exit(0)
}

// The same gate CI runs, before the tag exists rather than after.
if (skipChecks) {
  console.log('Skipping checks (--skip-checks)')
}
else {
  console.log('Running checks...')
  // pnpm is a .cmd shim on Windows, which only starts through a shell. The check
  // args have no spaces, so the shell's unquoted join is safe here (not for git -m).
  for (const [command, args] of CHECKS) {
    execFileSync(command, args, { stdio: 'inherit', shell: process.platform === 'win32' })
  }
}

// Work in progress goes in first, as its own commit, so the release commit
// below carries only the version bump.
if (git('status', '--porcelain')) {
  run('git', ['add', '-A'])
  run('git', ['commit', '-m', `chore: pre-release changes for ${tag}`])
}

writeFileSync(manifestPath, manifest.replace(versionField, `$1"${next}"`))

run('git', ['add', '-A'])
run('git', ['commit', '-m', `chore(release): ${tag}`])
run('git', ['tag', '-a', tag, '-m', tag])

const sha = git('rev-parse', '--short', 'HEAD')
console.log(`\nReleased ${latest} -> ${tag}  (commit ${sha}, tag ${tag})`)

// Two pushes, not --follow-tags: a combined push has landed the tag without
// GitHub raising a tag event, and the deploy workflow never started.
console.log(`\nPushing ${RELEASE_BRANCH}...`)
run('git', ['push', 'origin', RELEASE_BRANCH])
console.log(`Pushing ${tag}...`)
run('git', ['push', 'origin', tag])

if (noWatch) {
  console.log(`\n${tag} pushed. Follow it with: gh run list --branch ${tag}\n`)
  process.exit(0)
}

console.log('\nWaiting for the deploy workflow to start...')

let runId = ''
let ghMissing = false
for (let attempt = 0; attempt < 30 && !runId; attempt += 1) {
  const found = spawnSync(
    'gh',
    ['run', 'list', '--workflow', WORKFLOW, '--branch', tag, '--limit', '1', '--json', 'databaseId', '--jq', '.[0].databaseId // empty'],
    { encoding: 'utf8' },
  )
  if (found.error) {
    ghMissing = true
    break
  }
  runId = (found.stdout || '').trim()
  if (!runId) sleep(2000)
}

// A missing gh is not a failed release - the tag is pushed and the deploy is
// running; this terminal just cannot follow it. Say which of the two happened.
if (!runId) {
  console.log(
    ghMissing
      ? `\n${tag} pushed. gh is not installed here, so nothing to watch - follow it in the Actions tab.\n`
      : `\n${tag} pushed, but no deploy run appeared. Check: gh run list --branch ${tag}\n`,
  )
  process.exit(0)
}

// Print the id (and the URL) before following: if the watch is interrupted,
// that is the only way back to the run.
const repo = spawnSync('gh', ['repo', 'view', '--json', 'url', '--jq', '.url'], { encoding: 'utf8' })
const runUrl = repo.status === 0 ? `  ${repo.stdout.trim()}/actions/runs/${runId}` : ''
console.log(`Watching run ${runId}${runUrl}`)

// Not a raw throw: the release succeeded, the deploy did not, and the next move
// is reading that run's logs.
const outcome = watchRun(runId)
if (outcome !== 'success') {
  console.error(`\nrelease: Deploy ${outcome === 'timeout' ? 'did not finish within the watch window' : `failed (${outcome})`}. Logs:\n`)
  console.error(`  gh run view ${runId} --log-failed\n`)
  // Not "production still runs the previous tag": that tag is only what was cut
  // last, not necessarily what is live. The health endpoint is the honest answer.
  console.error(`The deploy stops at the failed step, so production was not half-applied.`)
  console.error(`What is actually live:\n\n  curl -s ${PROD_URL}/health\n`)
  console.error(`Fix and cut the next patch to roll forward.\n`)
  process.exit(1)
}

console.log(`\nDeployed ${tag}. ${PROD_URL}\n`)

// Colour and glyphs only when a human is watching: a redirected log or NO_COLOR
// gets the same text plain, and the glyphs fall back to ASCII outside UTF-8.
function paint(code, text) {
  if (!process.stdout.isTTY || process.env.NO_COLOR) return text
  return `\u001b[${code}m${text}\u001b[0m`
}

function bold(text) {
  return paint('1', text)
}

function dim(text) {
  return paint('2', text)
}

function green(text) {
  return paint('32', text)
}

function red(text) {
  return paint('31', text)
}

function yellow(text) {
  return paint('33', text)
}

function cyan(text) {
  return paint('36', text)
}

function glyph(name) {
  const utf8 = /utf-?8/i.test(process.env.LC_ALL || process.env.LC_CTYPE || process.env.LANG || '')
  if (name === 'ok') return utf8 ? '✓' : 'ok'
  if (name === 'fail') return utf8 ? '✗' : 'X'
  if (name === 'dot') return utf8 ? '·' : '-'
  if (name === 'skipped') return '-'
  return '*' // running
}

// One transient line on stderr keeps the run feeling live during a seven-minute
// image build without repainting the tree the way `gh run watch` does. Every
// permanent line goes through log(), which wipes it first, so stdout scrollback
// stays strictly append-only.
//
// `var`, not `let`, for the same reason the helpers are declarations: this block
// sits below its call site, and a `let` here is still in its temporal dead zone
// when the first log() runs, which throws instead of printing.
var statusLine = ''

function status(text) {
  if (!process.stdout.isTTY || process.env.NO_COLOR || text === statusLine) return
  process.stderr.write(`\r\u001b[2K${dim(text)}`)
  statusLine = text
}

function clearStatus() {
  if (!statusLine) return
  process.stderr.write('\r\u001b[2K')
  statusLine = ''
}

function log(text = '') {
  clearStatus()
  console.log(text)
}

/** Leading glyph for a job or step, in gh's own visual language. */
function symbol(conclusion) {
  if (conclusion === 'success') return green(glyph('ok'))
  if (conclusion === 'skipped') return dim(glyph('skipped'))
  if (conclusion === null || conclusion === undefined) return yellow(glyph('running'))
  return red(glyph('fail')) // failure, cancelled, timed_out, action_required
}

/** Trailing word for a finished job or run, so a non-success says what it was. */
function outcomeWord(conclusion) {
  if (conclusion === 'success') return green('ok')
  if (conclusion === 'skipped') return dim('skipped')
  if (conclusion === null || conclusion === undefined) return yellow('done')
  return red(conclusion)
}

function elapsed(startedAt, completedAt) {
  if (!startedAt || !completedAt) return ''
  const seconds = Math.round((Date.parse(completedAt) - Date.parse(startedAt)) / 1000)
  if (!Number.isFinite(seconds) || seconds < 0) return ''
  const text = seconds >= 60 ? `${Math.floor(seconds / 60)}m${seconds % 60}s` : `${seconds}s`
  return ` ${dim(`(${text})`)}`
}

/**
 * Follow a workflow run by polling. Returns its conclusion, or 'timeout' if it
 * never finished within WATCH_POLLS - capped, never `for(;;)`: our runners are
 * self-hosted, so a run that stays queued because nothing is online is normal,
 * and an uncapped loop turns that into a hung terminal.
 */
function watchRun(id, label) {
  const seen = new Set()
  let announcedQueue = false
  let printedHeader = false

  for (let poll = 0; poll < WATCH_POLLS; poll += 1) {
    const out = spawnSync(
      'gh',
      ['run', 'view', String(id), '--json', 'status,conclusion,jobs,displayTitle,workflowName,event,url'],
      { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 },
    )

    // A transient API error is not a failed release - keep polling.
    if (out.status === 0) {
      let data
      try {
        data = JSON.parse(out.stdout || '{}')
      }
      catch {
        data = {}
      }

      // The run header, once, in gh run watch's own shape - minus the repaint.
      if (!printedHeader && data.workflowName) {
        printedHeader = true
        log(
          `\n${yellow(glyph('running'))} ${bold(data.displayTitle || label)} ${data.workflowName} `
          + `${dim(glyph('dot'))} ${cyan(String(id))}`,
        )
        log(dim(`Triggered via ${data.event || 'push'}`))
        if (data.url) log(dim(data.url))
        log(`\n${bold('JOBS')}`)
      }

      const jobs = data.jobs ?? []
      if (!jobs.length && !announcedQueue) {
        announcedQueue = true
        log(dim('  queued...'))
      }

      let running = ''

      // Jobs run concurrently, so key every printed line rather than tracking a
      // "current job" cursor - that flips between parallel jobs and reprints
      // headers on every poll.
      for (const job of jobs) {
        const startKey = `start:${job.name}`
        if (job.status !== 'queued' && !seen.has(startKey)) {
          seen.add(startKey)
          log(
            `\n${yellow(glyph('running'))} ${bold(job.name)}`
            + (job.databaseId ? ` ${dim('(ID')} ${cyan(String(job.databaseId))}${dim(')')}` : ''),
          )
        }

        for (const step of job.steps ?? []) {
          const key = `${job.name}#${step.number}`
          if (step.status === 'completed' && !seen.has(key)) {
            seen.add(key)
            log(`  ${symbol(step.conclusion)} ${step.name}` + elapsed(step.startedAt, step.completedAt))
          }
          else if (step.status === 'in_progress' && !running) {
            running = `  ${glyph('running')} ${job.name}: ${step.name}`
          }
        }

        const doneKey = `done:${job.name}`
        if (job.status === 'completed' && !seen.has(doneKey)) {
          seen.add(doneKey)
          log(
            `  ${symbol(job.conclusion)} ${bold(job.name)}: ${outcomeWord(job.conclusion)}`
            + elapsed(job.startedAt, job.completedAt),
          )
        }
      }

      if (data.status === 'completed') {
        clearStatus()
        log(`\n${symbol(data.conclusion)} Run ${cyan(String(id))}: ${outcomeWord(data.conclusion)}`)
        return data.conclusion
      }

      status(running || '  waiting for a runner')
    }

    sleepSync(5000)
  }

  clearStatus()
  return 'timeout'
}

function sleepSync(milliseconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds)
}
