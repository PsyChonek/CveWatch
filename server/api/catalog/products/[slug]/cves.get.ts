import { catalogCvesSchema, catalogSlugSchema } from '../../../../../shared/validation'
import { publicCache } from '../../../../utils/cache'
import { getCatalogProduct } from '../../../../utils/catalog'
import { searchCves } from '../../../../utils/cve-feed'

// The CVEs of one catalog product, one feed page. Live from cves.product_keys, so a new
// CVE shows up before the next catalog run; cached for a minute like the feed.
export default defineCachedEventHandler(async (event) => {
  const slug = catalogSlugSchema.safeParse(getRouterParam(event, 'slug'))
  const product = slug.success ? await getCatalogProduct(slug.data) : null
  if (!product) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  const input = await getValidatedQuery(event, catalogCvesSchema.parse)
  return await searchCves(input, { productKey: product.key })
}, publicCache('catalog-product-cves', 60))
