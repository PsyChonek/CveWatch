import { describe, expect, it } from 'vitest'
import { digestSchedule, isValidTimeZone, localParts, scheduleDue, timeZoneNames, weekdayName } from '../../shared/schedule'
import { defaultFilters } from '../../shared/types'
import { channelInputSchema, channelPatchSchema, watchInputSchema } from '../../shared/validation'

const at = (iso: string) => new Date(iso)

describe('localParts', () => {
  it('reads the date, hour and ISO weekday in a zone', () => {
    // 2026-12-14 is a Monday.
    expect(localParts(at('2026-12-14T23:30:00Z'), 'UTC')).toEqual({ date: '2026-12-14', hour: 23, weekday: 1 })
    expect(localParts(at('2026-12-14T23:30:00Z'), 'Europe/Prague')).toEqual({ date: '2026-12-15', hour: 0, weekday: 2 })
    expect(localParts(at('2026-12-20T12:00:00Z'), 'UTC').weekday).toBe(7)
  })
})

describe('scheduleDue', () => {
  const prague = { hour: 7, timeZone: 'Europe/Prague' }

  it('is due during the hour in the zone, not the UTC hour', () => {
    // 07:15 in Prague is 06:15 UTC in winter.
    expect(scheduleDue(prague, at('2026-12-15T06:15:00Z'), null)).toBe(true)
    expect(scheduleDue(prague, at('2026-12-15T07:15:00Z'), null)).toBe(false)
  })

  it('works for zones with a half-hour offset', () => {
    // India is UTC+5:30, so 07:00 local starts at 01:30 UTC.
    const india = { hour: 7, timeZone: 'Asia/Kolkata' }
    expect(scheduleDue(india, at('2026-12-15T01:15:00Z'), null)).toBe(false)
    expect(scheduleDue(india, at('2026-12-15T01:45:00Z'), null)).toBe(true)
  })

  it('sends once per local day', () => {
    const now = at('2026-12-15T06:30:00Z')
    expect(scheduleDue(prague, now, at('2026-12-15T06:00:00Z'))).toBe(false)
    expect(scheduleDue(prague, now, at('2026-12-14T06:00:00Z'))).toBe(true)
    // 23:30 yesterday in Prague was another local day; 00:30 today was not, though both are the 14th in UTC.
    expect(scheduleDue(prague, now, at('2026-12-14T22:30:00Z'))).toBe(true)
    expect(scheduleDue(prague, now, at('2026-12-14T23:30:00Z'))).toBe(false)
  })

  it('checks the weekday in the zone', () => {
    // Monday 00:30 in Prague is still Sunday in UTC.
    const mondayMidnight = { hour: 0, weekday: 1, timeZone: 'Europe/Prague' }
    expect(scheduleDue(mondayMidnight, at('2026-12-13T23:30:00Z'), null)).toBe(true)
    expect(scheduleDue({ ...mondayMidnight, weekday: 7 }, at('2026-12-13T23:30:00Z'), null)).toBe(false)
  })

  it('sends a weekly one again the next week', () => {
    const weekly = { hour: 8, weekday: 1, timeZone: 'UTC' }
    expect(scheduleDue(weekly, at('2026-12-21T08:00:00Z'), at('2026-12-14T08:00:00Z'))).toBe(true)
    expect(scheduleDue(weekly, at('2026-12-21T08:45:00Z'), at('2026-12-21T08:00:00Z'))).toBe(false)
  })

  it('uses the next hour when daylight saving time skips the chosen one', () => {
    // 2027-03-28 in Prague: 02:00 jumps to 03:00 (01:00 UTC).
    const two = { hour: 2, timeZone: 'Europe/Prague' }
    expect(scheduleDue(two, at('2027-03-28T01:15:00Z'), at('2027-03-27T01:00:00Z'))).toBe(true)
    // On a normal day 03:00 is not a stand-in for 02:00.
    expect(scheduleDue(two, at('2027-03-30T01:15:00Z'), at('2027-03-29T00:00:00Z'))).toBe(false)
  })

  it('does not send twice when an hour repeats', () => {
    // 2026-10-25 in Prague: 02:00 to 03:00 happens twice (00:00 and 01:00 UTC).
    const two = { hour: 2, timeZone: 'Europe/Prague' }
    expect(scheduleDue(two, at('2026-10-25T00:15:00Z'), null)).toBe(true)
    expect(scheduleDue(two, at('2026-10-25T01:15:00Z'), at('2026-10-25T00:15:00Z'))).toBe(false)
  })
})

describe('digestSchedule', () => {
  it('uses the weekday only for a weekly watch', () => {
    const watch = { digestHour: 9, digestDay: 5, digestTimeZone: 'Europe/Prague' }
    expect(digestSchedule({ ...watch, mode: 'weekly' })).toEqual({ hour: 9, weekday: 5, timeZone: 'Europe/Prague' })
    expect(digestSchedule({ ...watch, mode: 'daily' }).weekday).toBeNull()
    expect(digestSchedule({ ...watch, mode: 'instant' }).weekday).toBeNull()
  })
})

describe('time zones', () => {
  it('knows IANA names and refuses others', () => {
    expect(isValidTimeZone('Europe/Prague')).toBe(true)
    expect(isValidTimeZone('UTC')).toBe(true)
    expect(isValidTimeZone('Mars/Olympus')).toBe(false)
    expect(isValidTimeZone('')).toBe(false)
  })

  it('lists UTC first', () => {
    const names = timeZoneNames()
    expect(names[0]).toBe('UTC')
    expect(names.filter(n => n === 'UTC')).toHaveLength(1)
  })

  it('names ISO weekdays', () => {
    expect(weekdayName(1, 'en')).toBe('Monday')
    expect(weekdayName(7, 'en')).toBe('Sunday')
  })
})

describe('schedule validation', () => {
  const watch = { name: 'W', rules: [{ type: 'keyword', value: 'keycloak' }], filters: defaultFilters, digestHour: 7, channelIds: [] }

  it('takes a weekly watch with a day and a zone', () => {
    const parsed = watchInputSchema.parse({ ...watch, mode: 'weekly', digestDay: 5, digestTimeZone: 'Europe/Prague' })
    expect(parsed).toMatchObject({ mode: 'weekly', digestDay: 5, digestTimeZone: 'Europe/Prague' })
  })

  it('leaves day and zone out when not sent, so a save keeps them', () => {
    const parsed = watchInputSchema.parse({ ...watch, mode: 'daily' })
    expect(parsed.digestDay).toBeUndefined()
    expect(parsed.digestTimeZone).toBeUndefined()
  })

  it('refuses an unknown zone and a weekday out of range', () => {
    expect(watchInputSchema.safeParse({ ...watch, mode: 'daily', digestTimeZone: 'Nowhere/Town' }).success).toBe(false)
    expect(watchInputSchema.safeParse({ ...watch, mode: 'weekly', digestDay: 0 }).success).toBe(false)
    expect(watchInputSchema.safeParse({ ...watch, mode: 'monthly' }).success).toBe(false)
  })

  it('gives a new channel the Monday 08:00 UTC check-in by default', () => {
    const parsed = channelInputSchema.parse({ type: 'slack', name: 'S', url: 'https://hooks.slack.com/services/a/b/c' })
    expect(parsed).toMatchObject({ heartbeatDay: 1, heartbeatHour: 8, heartbeatTimeZone: 'UTC' })
    expect(channelPatchSchema.safeParse({ heartbeatHour: 24 }).success).toBe(false)
    // Nothing else, in particular no `template: null` that would wipe the channel's text.
    expect(channelPatchSchema.parse({ heartbeatTimeZone: 'America/New_York' })).toEqual({ heartbeatTimeZone: 'America/New_York' })
    expect(channelPatchSchema.parse({ heartbeat: false })).toEqual({ heartbeat: false })
    expect(channelPatchSchema.parse({ template: '  ' })).toEqual({ template: null })
  })
})
