import { pruneOldData } from '../../utils/health'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'maintenance:prune', description: 'Delete expired link codes and old delivery records' },
  run: () => runJob('maintenance:prune', () => pruneOldData()),
})
