import { processHeartbeats } from '../../utils/dispatch'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'dispatch:heartbeat', description: 'Weekly check-in message to channels that asked for one' },
  run: () => runJob('dispatch:heartbeat', () => processHeartbeats()),
})
