import { catalogListSchema, catalogSlugSchema } from '../../../../shared/validation'
import { publicCache } from '../../../utils/cache'
import { getCatalogVendor, listCatalog } from '../../../utils/catalog'

// A vendor and one page of its products. A 404 is never cached.
export default defineCachedEventHandler(async (event) => {
  const slug = catalogSlugSchema.safeParse(getRouterParam(event, 'slug'))
  const vendor = slug.success ? await getCatalogVendor(slug.data) : null
  if (!vendor) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  const input = await getValidatedQuery(event, catalogListSchema.parse)
  return { ...vendor, list: await listCatalog({ ...input, vendorSlug: vendor.vendorSlug }) }
}, publicCache('catalog-vendor', 600))
