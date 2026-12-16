import { cveSearchSchema } from '../../../shared/validation'
import { publicCache } from '../../utils/cache'
import { searchCves } from '../../utils/cve-feed'

// The public feed. Cached per query string for a minute: the CVE List lands every
// 5 minutes, and the home page alone asks for two feeds on every visit.
export default defineCachedEventHandler(async (event) => {
  return await searchCves(await getValidatedQuery(event, cveSearchSchema.parse))
}, publicCache('cves', 60))
