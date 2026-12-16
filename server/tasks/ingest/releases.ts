import { ingestReleases } from '../../utils/sources/releases'
import { runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:releases', description: 'Check GitHub release feeds of watched repositories' },
  run: () => runJob('ingest:releases', () => runSource('releases', () => ingestReleases())),
})
