import { desc, isNotNull, or, gte } from 'drizzle-orm'
import { publicCache } from '../utils/cache'
import { useDb, schema } from '../utils/db'

const staticPages = ['/', '/cve', '/kev', '/products', '/stats', '/status', '/guide', '/privacy', '/terms']

export default defineCachedEventHandler(async (event) => {
  const site = useRuntimeConfig(event).public.siteUrl.replace(/\/$/, '')
  const since = new Date(Date.now() - 90 * 24 * 3600 * 1000)
  const rows = await useDb().select({ id: schema.cves.id, updatedAt: schema.cves.updatedAt })
    .from(schema.cves)
    .where(or(gte(schema.cves.publishedAt, since), isNotNull(schema.cves.kevAddedAt)))
    .orderBy(desc(schema.cves.publishedAt))
    .limit(45000)
  const urls = [
    ...staticPages.map(p => `<url><loc>${site}${p}</loc><xhtml:link rel="alternate" hreflang="en" href="${site}${p}"/><xhtml:link rel="alternate" hreflang="cs" href="${site}/cs${p === '/' ? '' : p}"/></url>`),
    ...rows.map(r => `<url><loc>${site}/cve/${r.id}</loc>${r.updatedAt ? `<lastmod>${r.updatedAt.toISOString()}</lastmod>` : ''}</url>`),
  ]
  setHeader(event, 'content-type', 'application/xml; charset=utf-8')
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">${urls.join('')}</urlset>`
}, publicCache('sitemap', 3600))
