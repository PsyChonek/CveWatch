import { ingestGhsa } from '../../utils/sources/ghsa'
import { backfillDays, runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:ghsa', description: 'Pull GitHub-reviewed security advisories' },
  run: () => runJob('ingest:ghsa', () => runSource('ghsa', cursor => ingestGhsa(cursor, backfillDays(), process.env.NUXT_GITHUB_TOKEN))),
})
