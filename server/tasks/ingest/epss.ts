import { ingestEpss } from '../../utils/sources/epss'
import { runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:epss', description: 'Apply the daily EPSS exploit prediction scores' },
  run: () => runJob('ingest:epss', () => runSource('epss', cursor => ingestEpss(cursor))),
})
