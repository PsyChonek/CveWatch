import { processDigests } from '../../utils/dispatch'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'dispatch:digest', description: 'Send the daily and weekly digests that are due now' },
  run: () => runJob('dispatch:digest', () => processDigests()),
})
