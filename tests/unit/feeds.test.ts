import { describe, expect, it } from 'vitest'
import { parseDeltaLog } from '../../server/utils/sources/cvelist'
import { parseReleasesAtom } from '../../server/utils/sources/releases'

const deltaLog = `[
  {
    "fetchTime": "2026-12-16T10:42:48.037Z",
    "numberOfChanges": 1,
    "new": [
      {
        "cveId": "CVE-2026-1",
        "githubLink": "https://example/1.json"
      }
    ],
    "updated": []
  },
  {
    "fetchTime": "2026-12-16T10:36:52.187Z",
    "numberOfChanges": 1,
    "new": [],
    "updated": [
      {
        "cveId": "CVE-2026-2",
        "githubLink": "https://example/2.json"
      }
    ]
  },
  {
    "fetchTime": "2026-12-16T10:30:00.558Z",
    "new": [`

describe('parseDeltaLog', () => {
  it('keeps only complete windows from a byte range', () => {
    const windows = parseDeltaLog(deltaLog, false)
    expect(windows.map(w => w.fetchTime)).toEqual(['2026-12-16T10:42:48.037Z', '2026-12-16T10:36:52.187Z'])
  })
})

describe('parseReleasesAtom', () => {
  it('reads tags, links and CVE ids from a GitHub releases feed', () => {
    const xml = `<?xml version="1.0"?><feed><entry>
      <id>tag:github.com,2008:Repository/1/26.8.3</id>
      <updated>2026-12-15T15:53:20Z</updated>
      <link rel="alternate" type="text/html" href="https://github.com/keycloak/keycloak/releases/tag/26.8.3"/>
      <title>26.8.3</title>
      <content type="html">&lt;p&gt;Fixes CVE-2026-127227 and cve-2026-114461&lt;/p&gt;</content>
    </entry></feed>`
    const [release] = parseReleasesAtom(xml)
    expect(release).toMatchObject({
      tag: '26.8.3',
      url: 'https://github.com/keycloak/keycloak/releases/tag/26.8.3',
      cveIds: ['CVE-2026-127227', 'CVE-2026-114461'],
    })
    expect(release!.publishedAt.toISOString()).toBe('2026-12-15T15:53:20.000Z')
  })
})
