import { ingestNames } from '../../utils/sources/names'
import { runJob } from '../../utils/jobs'
import { runSource } from '../../utils/store'

export default defineTask({
  meta: { name: 'ingest:names', description: 'Import vulnerability names (NemesIIS, Log4Shell) from the Named Vulnerabilities Dataset' },
  run: () => runJob('ingest:names', () => runSource('names', cursor => ingestNames(cursor))),
})
