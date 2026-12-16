import { ingestCveList } from '../../utils/sources/cvelist'
import { backfillDays, runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:cvelist', description: 'Pull new and updated CVE records from the CVE List' },
  run: () => runJob('ingest:cvelist', () => runSource('cvelist', cursor => ingestCveList(cursor, backfillDays()))),
})
