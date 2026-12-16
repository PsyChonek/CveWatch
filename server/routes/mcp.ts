import { handleMcpPost } from '../utils/mcp'

// MCP over Streamable HTTP, stateless and bearer-token only. POST carries the JSON-RPC
// messages. This server never opens a stream of its own, so GET (the optional server
// to client stream) and DELETE (ending a session, of which there are none) are 405.
export default defineEventHandler(async (event) => {
  if (event.method === 'POST') return await handleMcpPost(event)
  setResponseStatus(event, 405)
  setResponseHeader(event, 'allow', 'POST')
  return { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed. Send JSON-RPC messages with POST.' }, id: null }
})
