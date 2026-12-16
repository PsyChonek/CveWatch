import { buildOpenApi } from '../../../shared/openapi'
import { publicCache } from '../../utils/cache'

// The OpenAPI 3.1 description of /api/v1. Public: reading it needs no token.
export default defineCachedEventHandler((event) => {
  return buildOpenApi(useRuntimeConfig(event).public.siteUrl)
}, publicCache('openapi', 3600))
