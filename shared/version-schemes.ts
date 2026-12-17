// Version comparison per package ecosystem. Every scheme answers "a < b", "a = b" or
// "a > b", or null when either string is not a version of that scheme. Callers treat
// null as "unknown" and keep the alert, so a scheme may be strict about its input.
export type VersionScheme = 'semver' | 'npm' | 'go' | 'rust' | 'nuget' | 'maven' | 'pip' | 'rubygems' | 'composer'

const ecosystemSchemes: Record<string, VersionScheme> = {
  npm: 'npm',
  go: 'go',
  rust: 'rust',
  nuget: 'nuget',
  maven: 'maven',
  pip: 'pip',
  rubygems: 'rubygems',
  composer: 'composer',
}

// Ecosystems without a comparator here (actions, pub, swift, erlang, anything new)
// have no scheme, so their ranges are never used to drop an alert.
export function schemeForEcosystem(ecosystem: string): VersionScheme | null {
  return ecosystemSchemes[ecosystem.toLowerCase()] ?? null
}

// The version a user lists is what they run, so it has to name one release. Comparing
// "24" as if it were 24.0.0 would drop a CVE that starts at 24.2.0 from someone who
// runs 24.3.1, so a release line or a moving tag never decides anything (callers get
// "unknown" and keep the alert).
const floatingWords = /^(?:latest|lts|stable|current|newest|edge|next|nightly|canary|main|master|head|trunk|dev|snapshot|release)$/i

// A tag, a wildcard ("24.x", "*") or a range ("^24.1.0", ">=2"): text that points at
// more than one release. Anything else, even odd text, is left to the parsers.
export function isFloatingVersion(input: string): boolean {
  const text = input.trim()
  return floatingWords.test(text)
    || /^[~^<>=*]/.test(text)
    || /(?:^|[.\-_+])[x*](?:[.\-_+]|$)/i.test(text)
}

// Numbers an exact release carries. semver requires three, so "24.2" is a line there;
// PyPI, Maven and RubyGems publish two-number releases, NuGet and Composer mostly three.
const exactParts: Record<VersionScheme, number> = {
  semver: 3,
  npm: 3,
  go: 3,
  rust: 3,
  nuget: 3,
  composer: 3,
  maven: 2,
  pip: 2,
  rubygems: 2,
}

export function isExactVersion(versionScheme: VersionScheme, input: string): boolean {
  const text = input.trim()
  if (isFloatingVersion(text)) return false
  const m = text.match(/^v?(?:\d+!)?(\d+(?:\.\d+)*)/i)
  return m !== null && m[1]!.split('.').length >= exactParts[versionScheme]
}

const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0)

function compareNumbers(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0)
    if (diff) return sign(diff)
  }
  return 0
}

function toNumber(digits: string): number {
  // Past 15 digits a double loses precision, and no real version has that many.
  if (digits.length > 15) throw new RangeError('number too long')
  return Number(digits)
}

// --- semver (npm, Go modules, Cargo) and NuGet, which adds a fourth number ---

interface Semver { nums: number[], pre: string[] }

function semverParser(maxParts: number, ignoreCase: boolean) {
  return (input: string): Semver | null => {
    const m = input.trim().replace(/^v/i, '').match(/^(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/)
    if (!m) return null
    const nums = m[1]!.split('.')
    if (nums.length > maxParts) return null
    const pre = m[2] ? m[2].split('.') : []
    if (pre.some(id => id === '')) return null
    return { nums: nums.map(toNumber), pre: ignoreCase ? pre.map(id => id.toLowerCase()) : pre }
  }
}

function compareSemver(a: Semver, b: Semver): number {
  const nums = compareNumbers(a.nums, b.nums)
  if (nums) return nums
  // A release sorts after any of its pre-releases.
  if (!a.pre.length || !b.pre.length) return sign(b.pre.length - a.pre.length)
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i]
    const y = b.pre[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    const xNumeric = /^\d+$/.test(x)
    const yNumeric = /^\d+$/.test(y)
    if (xNumeric && yNumeric) {
      const diff = toNumber(x) - toNumber(y)
      if (diff) return sign(diff)
    }
    else if (xNumeric !== yNumeric) {
      return xNumeric ? -1 : 1
    }
    else if (x !== y) {
      return x < y ? -1 : 1
    }
  }
  return 0
}

// --- Maven, a port of org.apache.maven.artifact.versioning.ComparableVersion ---

type MavenItem
  = | { kind: 'int', value: number }
    | { kind: 'str', value: string }
    | { kind: 'list', items: MavenItem[] }

const mavenQualifiers = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp']
const mavenAliases: Record<string, string> = { ga: '', final: '', release: '', cr: 'rc' }
const mavenZero: MavenItem = { kind: 'int', value: 0 }

function mavenString(raw: string, followedByDigit: boolean): MavenItem {
  let value = raw
  if (followedByDigit && value.length === 1) {
    value = value === 'a' ? 'alpha' : value === 'b' ? 'beta' : value === 'm' ? 'milestone' : value
  }
  return { kind: 'str', value: mavenAliases[value] ?? value }
}

function mavenItem(isDigit: boolean, text: string): MavenItem {
  return isDigit ? { kind: 'int', value: toNumber(text) } : mavenString(text, false)
}

function mavenIsNull(item: MavenItem): boolean {
  return item.kind === 'int' ? item.value === 0 : item.kind === 'str' ? item.value === '' : item.items.length === 0
}

// Trailing "null" items (0, "", empty list) do not count: 1.0 equals 1.
function mavenNormalize(list: Extract<MavenItem, { kind: 'list' }>) {
  for (let i = list.items.length - 1; i >= 0; i--) {
    const last = list.items[i]!
    if (mavenIsNull(last)) list.items.splice(i, 1)
    else if (last.kind !== 'list') break
  }
}

function parseMaven(input: string): MavenItem | null {
  const version = input.trim().toLowerCase()
  if (!version) return null
  const root: Extract<MavenItem, { kind: 'list' }> = { kind: 'list', items: [] }
  let list = root
  const stack = [root]
  const nest = () => {
    const next: typeof root = { kind: 'list', items: [] }
    list.items.push(next)
    list = next
    stack.push(next)
  }
  let isDigit = false
  let start = 0
  try {
    for (let i = 0; i < version.length; i++) {
      const c = version[i]!
      if (c === '.' || c === '-') {
        list.items.push(i === start ? mavenZero : mavenItem(isDigit, version.slice(start, i)))
        start = i + 1
        if (c === '-') nest()
      }
      else if (c >= '0' && c <= '9') {
        if (!isDigit && i > start) {
          list.items.push(mavenString(version.slice(start, i), true))
          start = i
          nest()
        }
        isDigit = true
      }
      else {
        if (isDigit && i > start) {
          list.items.push(mavenItem(true, version.slice(start, i)))
          start = i
          nest()
        }
        isDigit = false
      }
    }
    if (version.length > start) list.items.push(mavenItem(isDigit, version.slice(start)))
  }
  catch {
    return null
  }
  while (stack.length) mavenNormalize(stack.pop()!)
  return root
}

// Known qualifiers sort by their position; unknown ones sort after them, alphabetically.
const mavenQualifierKey = (q: string) => {
  const index = mavenQualifiers.indexOf(q)
  return index === -1 ? `${mavenQualifiers.length}-${q}` : String(index)
}

function compareMavenItem(a: MavenItem, b: MavenItem | null): number {
  if (b === null) {
    if (a.kind === 'int') return a.value === 0 ? 0 : 1
    if (a.kind === 'str') return compareStrings(mavenQualifierKey(a.value), mavenQualifierKey(''))
    return a.items.length ? compareMavenItem(a.items[0]!, null) : 0
  }
  if (a.kind === 'int') return b.kind === 'int' ? sign(a.value - b.value) : 1
  if (a.kind === 'str') return b.kind === 'int' ? -1 : b.kind === 'str' ? compareStrings(mavenQualifierKey(a.value), mavenQualifierKey(b.value)) : -1
  if (b.kind === 'int') return -1
  if (b.kind === 'str') return 1
  for (let i = 0; i < Math.max(a.items.length, b.items.length); i++) {
    const l = a.items[i] ?? null
    const r = b.items[i] ?? null
    const result = l === null ? (r === null ? 0 : -compareMavenItem(r, null)) : compareMavenItem(l, r)
    if (result) return result
  }
  return 0
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

// --- PyPI, PEP 440 ---

interface Pep440 {
  epoch: number
  release: number[]
  pre: [number, number] | null
  post: number | null
  dev: number | null
  local: (number | string)[] | null
}

const pep440Pattern = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/i

function parsePep440(input: string): Pep440 | null {
  const m = input.trim().match(pep440Pattern)
  if (!m) return null
  const letter = m[3]?.toLowerCase()
  return {
    epoch: m[1] ? toNumber(m[1]) : 0,
    release: m[2]!.split('.').map(toNumber),
    // a < b < rc; "c", "pre" and "preview" are spellings of rc.
    pre: letter ? [letter.startsWith('a') ? 0 : letter.startsWith('b') ? 1 : 2, toNumber(m[4] ?? '0')] : null,
    // "1.0-1" is an implicit post release.
    post: m[5] !== undefined ? toNumber(m[5]) : m[6] ? toNumber(m[7] ?? '0') : null,
    dev: m[8] ? toNumber(m[9] ?? '0') : null,
    local: m[10] ? m[10].toLowerCase().split(/[-_.]/).map(s => (/^\d+$/.test(s) ? toNumber(s) : s)) : null,
  }
}

function comparePep440(a: Pep440, b: Pep440): number {
  if (a.epoch !== b.epoch) return sign(a.epoch - b.epoch)
  const release = compareNumbers(a.release, b.release)
  if (release) return release
  // A dev release of a final version sorts before its pre-releases, a final after them.
  const preRank = (v: Pep440) => (v.pre ? v.pre[0] : v.post === null && v.dev !== null ? -1 : 3)
  const pre = preRank(a) - preRank(b) || (a.pre && b.pre ? a.pre[1] - b.pre[1] : 0)
  if (pre) return sign(pre)
  const post = (a.post ?? -1) - (b.post ?? -1)
  if (post) return sign(post)
  // No dev segment is the later one: 1.0 comes after 1.0.dev1.
  if (a.dev !== b.dev) return a.dev === null ? 1 : b.dev === null ? -1 : sign(a.dev - b.dev)
  if (!a.local || !b.local) return a.local ? 1 : b.local ? -1 : 0
  for (let i = 0; i < Math.max(a.local.length, b.local.length); i++) {
    const x = a.local[i]
    const y = b.local[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (x === y) continue
    if (typeof x === 'number' && typeof y === 'number') return sign(x - y)
    if (typeof x === 'number') return 1
    if (typeof y === 'number') return -1
    return x < y ? -1 : 1
  }
  return 0
}

// --- RubyGems, Gem::Version ---

type GemSegment = number | string

function parseGem(input: string): GemSegment[] | null {
  const text = input.trim()
  if (!/^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/.test(text)) return null
  // Gem::Version reads "1.0-beta" as "1.0.pre.beta".
  const parts = text.replace(/-/g, '.pre.').match(/[0-9]+|[a-z]+/gi) ?? []
  try {
    return parts.map(p => (/^\d/.test(p) ? toNumber(p) : p))
  }
  catch {
    return null
  }
}

// Trailing zeros are noise in the numeric part and in the pre-release part: 1.0 = 1.
function canonicalGem(segments: GemSegment[]): GemSegment[] {
  const stringStart = segments.findIndex(s => typeof s === 'string')
  const split = stringStart === -1 ? segments.length : stringStart
  const trim = (list: GemSegment[]) => {
    const copy = [...list]
    while (copy.length && copy[copy.length - 1] === 0) copy.pop()
    return copy
  }
  return [...trim(segments.slice(0, split)), ...trim(segments.slice(split))]
}

function compareGem(a: GemSegment[], b: GemSegment[]): number {
  const x = canonicalGem(a)
  const y = canonicalGem(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const l = x[i] ?? 0
    const r = y[i] ?? 0
    if (l === r) continue
    // A string segment marks a pre-release, which sorts before the plain number.
    if (typeof l === 'string' && typeof r === 'number') return -1
    if (typeof l === 'number' && typeof r === 'string') return 1
    return l < r ? -1 : 1
  }
  return 0
}

// --- Composer ---

interface Composer { nums: number[], stability: number, modifier: number }

const composerStability: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, patch: 5, pl: 5, p: 5 }

function parseComposer(input: string): Composer | null {
  const m = input.trim().match(/^v?(\d+(?:\.\d+){0,3})(?:[-_.]?(dev|alpha|a|beta|b|rc|patch|pl|p)[-_.]?(\d+)?)?$/i)
  if (!m) return null
  return {
    nums: m[1]!.split('.').map(toNumber),
    // No modifier means a stable release: above rc, below patch levels.
    stability: m[2] ? composerStability[m[2].toLowerCase()]! : 4,
    modifier: m[3] ? toNumber(m[3]) : 0,
  }
}

function compareComposer(a: Composer, b: Composer): number {
  return compareNumbers(a.nums, b.nums) || sign(a.stability - b.stability) || sign(a.modifier - b.modifier)
}

// --- dispatch ---

function scheme<K>(parse: (v: string) => K | null, compare: (a: K, b: K) => number) {
  return (a: string, b: string): number | null => {
    try {
      const x = parse(a)
      const y = x === null ? null : parse(b)
      return x === null || y === null ? null : compare(x, y)
    }
    catch {
      return null
    }
  }
}

const semver = scheme(semverParser(3, false), compareSemver)
const comparators: Record<VersionScheme, (a: string, b: string) => number | null> = {
  semver,
  npm: semver,
  go: semver,
  rust: semver,
  nuget: scheme(semverParser(4, true), compareSemver),
  maven: scheme(parseMaven, compareMavenItem),
  pip: scheme(parsePep440, comparePep440),
  rubygems: scheme(parseGem, compareGem),
  composer: scheme(parseComposer, compareComposer),
}

export function compareVersions(versionScheme: VersionScheme, a: string, b: string): number | null {
  return comparators[versionScheme](a, b)
}
