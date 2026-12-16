import { processDigests } from '../../utils/dispatch'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'dispatch:digest', description: 'Send daily digests that are due this hour' },
  run: () => runJob('dispatch:digest', () => processDigests()),
})
