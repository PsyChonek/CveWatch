import { publicCache } from '../../utils/cache'
import { productSlugsForCve } from '../../utils/catalog'
import { getCveRecord } from '../../utils/cve-feed'

// One CVE record. Cached for 10 minutes, since crawlers walk every id in the sitemap.
// A 404 is never cached. `productSlugs` gives the catalog page of each affected entry,
// by position, or null while the catalog has not picked the product up yet.
export default defineCachedEventHandler(async (event) => {
  const record = await getCveRecord(getRouterParam(event, 'id')!)
  if (!record) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  return { ...record, productSlugs: await productSlugsForCve(record.id) }
}, publicCache('cve', 600))
