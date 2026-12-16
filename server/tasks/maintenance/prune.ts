import { pruneOldData } from '../../utils/health'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'maintenance:prune', description: 'Delete expired link codes, old alerts, run logs and usage counters' },
  run: () => runJob('maintenance:prune', () => pruneOldData()),
})
