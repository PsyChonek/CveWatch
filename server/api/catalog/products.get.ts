import { catalogListSchema } from '../../../shared/validation'
import { publicCache } from '../../utils/cache'
import { listCatalog } from '../../utils/catalog'

// The public product catalog, one page. Cached for 10 minutes: the counts only move
// when maintenance:catalog runs.
export default defineCachedEventHandler(async (event) => {
  return await listCatalog(await getValidatedQuery(event, catalogListSchema.parse))
}, publicCache('catalog-products', 600))
