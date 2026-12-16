import { publicCache } from '../../utils/cache'
import { getCveRecord } from '../../utils/cve-feed'

// One CVE record. Cached for 10 minutes, since crawlers walk every id in the sitemap.
// A 404 is never cached.
export default defineCachedEventHandler(async (event) => {
  const record = await getCveRecord(getRouterParam(event, 'id')!)
  if (!record) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  return record
}, publicCache('cve', 600))
