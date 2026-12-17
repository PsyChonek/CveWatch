import { ownedChannel, requireTeam } from '../../../utils/auth'
import type { AlertItem } from '../../../utils/channels'
import { sendToChannelRow } from '../../../utils/dispatch'

const sample: AlertItem = {
  kind: 'cve',
  id: 'CVE-0000-0000',
  title: 'Test alert from CVEWatch',
  url: `${(process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000').replace(/\/$/, '')}/app/channels`,
  summary: 'This is a test message. If you can read it, the channel works.',
  severity: 'HIGH',
  score: 8.1,
  epss: null,
  kevAddedAt: null,
  kevDueDate: null,
  ransomware: null,
  products: ['Example vendor Example product'],
  cveIds: [],
  watchName: 'Test',
  matchedBy: 'manual test',
  publishedAt: new Date().toISOString(),
}

export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event, 'write')
  const channel = await ownedChannel(teamId, getRouterParam(event, 'id')!)
  const result = await sendToChannelRow(channel, [sample])
  return { ok: result.ok, error: result.ok ? null : result.error }
})
