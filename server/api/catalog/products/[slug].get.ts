import { catalogSlugSchema } from '../../../../shared/validation'
import { publicCache } from '../../../utils/cache'
import { getCatalogProduct } from '../../../utils/catalog'

// One catalog product with its CVEs per year. A 404 is never cached.
export default defineCachedEventHandler(async (event) => {
  const slug = catalogSlugSchema.safeParse(getRouterParam(event, 'slug'))
  const product = slug.success ? await getCatalogProduct(slug.data) : null
  if (!product) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  return product
}, publicCache('catalog-product', 600))
