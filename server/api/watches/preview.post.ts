import { previewInputSchema } from '../../../shared/validation'
import { previewWatch } from '../../utils/watch-api'

// Shows what a watch would have caught over the last N days. Public, so the
// landing page can demo it without an account; it has its own per-IP bucket in
// nuxt.config.ts because it is the heaviest query of the app.
export default defineEventHandler(async (event) => {
  return await previewWatch(await readValidatedBody(event, previewInputSchema.parse))
})
