// Why an alert arrives now. The headline of every chat message starts with it, templates
// read it as `{{event}}`, and webhooks get it as `event` on each item.
//
// - `new`: a CVE published lately (within `newCveHours` of the alert).
// - `updated`: an older CVE that alerts because its record changed. It is still inside the
//   new-CVE window (server/utils/dispatch.ts), or it would not alert at all.
// - `kev`: CISA just added the CVE to its catalog of exploited vulnerabilities.
// - `epss`: the CVE's EPSS crossed a minimum of the watch or of a route.
// - `release`: a release of a watched repository.
export const alertEvents = ['new', 'updated', 'kev', 'epss', 'release'] as const
export type AlertEvent = typeof alertEvents[number]

// A CVE record usually gets its score and affected products in the hours after it is
// published (CISA ADP, the vendor's own update). An alert that waited for one of those is
// still news about a fresh CVE, so "new" covers the first two days.
export const newCveHours = 48

export function cveEvent(publishedAt: Date | null, now = Date.now()): 'new' | 'updated' {
  return publishedAt && now - publishedAt.getTime() > newCveHours * 3600 * 1000 ? 'updated' : 'new'
}

// Alerts from before the event was stored read as their kind did then.
export function storedEvent(event: string | null, kind: 'cve' | 'kev' | 'release'): AlertEvent {
  if (event && (alertEvents as readonly string[]).includes(event)) return event as AlertEvent
  return kind === 'cve' ? 'new' : kind
}

// The start of the headline, in English like the rest of the message.
export const eventHeadlines: Record<AlertEvent, string> = {
  new: 'New CVE',
  updated: 'Updated CVE',
  kev: 'Actively exploited (CISA KEV)',
  epss: 'EPSS rise',
  release: 'New release',
}

// What `{{event}}` reads in a template.
export const eventWords: Record<AlertEvent, string> = {
  new: 'new',
  updated: 'updated',
  kev: 'exploited',
  epss: 'epss rise',
  release: 'release',
}
