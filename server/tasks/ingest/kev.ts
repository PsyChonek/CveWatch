import { ingestKev } from '../../utils/sources/kev'
import { runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:kev', description: 'Pull the CISA Known Exploited Vulnerabilities catalog' },
  run: () => runJob('ingest:kev', () => runSource('kev', cursor => ingestKev(cursor))),
})
