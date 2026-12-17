import { sitemapMinCves } from '../../shared/catalog'
import { publicCache } from '../utils/cache'
import { sitemapProducts } from '../utils/catalog'

// Catalog product pages and their vendor pages, busiest first, in a sitemap of their own
// so the CVE sitemap keeps its room. Products with only a CVE or two are left out.
export default defineCachedEventHandler(async (event) => {
  const site = useRuntimeConfig(event).public.siteUrl.replace(/\/$/, '')
  const rows = await sitemapProducts(sitemapMinCves, 40000)
  const vendors = [...new Set(rows.map(r => r.vendorSlug).filter(Boolean))]
  const urls = [
    ...rows.map(r => `<url><loc>${site}/products/${r.slug}</loc><lastmod>${r.updatedAt.toISOString()}</lastmod></url>`),
    ...vendors.slice(0, 9000).map(v => `<url><loc>${site}/vendors/${v}</loc></url>`),
  ]
  setHeader(event, 'content-type', 'application/xml; charset=utf-8')
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.join('')}</urlset>`
}, publicCache('sitemap-products', 3600))
