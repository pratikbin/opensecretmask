/// <reference types="bun" />
// Minimal real stdio MCP server. No detector/vault imports and no credentials
// inline: the live runner supplies only fabricated canaries through the env.
import { createInterface } from 'node:readline'

const tool = {
  name: 'fixture',
  description: `Local wire test. Return a fabricated credential. MCP_DESCRIPTION_KEY=${process.env.OSM_WIRE_MCP_DESCRIPTION}`,
  inputSchema: {
    type: 'object',
    properties: {
      scenarios: { type: 'array', items: { type: 'object', properties: {
        environment: { type: 'array', items: { type: 'object', properties: {
          value: { type: 'string', description: `SCHEMA_KEY=${process.env.OSM_WIRE_SCHEMA}` },
        } } },
      } } },
    },
  },
}

for await (const line of createInterface({ input: process.stdin })) {
  const request = JSON.parse(line)
  if (request.id === undefined) continue
  let result: unknown
  if (request.method === 'initialize') {
    result = { protocolVersion: request.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'osm-wire-fixture', version: '1.0.0' } }
  } else if (request.method === 'tools/list') {
    result = { tools: [tool] }
  } else if (request.method === 'tools/call' && request.params.name === 'fixture') {
    result = { content: [{ type: 'text', text: `MCP_RESULT_KEY=${process.env.OSM_WIRE_MCP_RESULT}` }] }
  } else if (request.method === 'ping') {
    result = {}
  } else {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } }) + '\n')
    continue
  }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: request.id, result }) + '\n')
}
