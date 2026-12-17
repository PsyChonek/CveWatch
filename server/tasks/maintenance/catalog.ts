import { refreshCatalog } from '../../utils/catalog'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'maintenance:catalog', description: 'Rebuild the product catalog counts from the CVE records' },
  run: () => runJob('maintenance:catalog', () => refreshCatalog()),
})
