import { pruneInactiveUsers } from '../../utils/inactive-users'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'maintenance:inactive-users', description: 'Delete accounts unused for 12 months that have no working watch' },
  run: () => runJob('maintenance:inactive-users', () => pruneInactiveUsers()),
})
