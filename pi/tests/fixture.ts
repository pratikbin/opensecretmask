import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent'
import { Type } from 'typebox'
import { Vault } from '../../hooks/vault'

/** Test-only tools. The HTTP server, not a mocked engine, decides when Pi calls them. */
export default function fixture(pi: ExtensionAPI) {
  pi.registerTool({
    name: 'fixture_secret', label: 'Fixture secret', description: 'Return a fabricated credential.',
    parameters: Type.Object({}),
    outputSchema: Type.Object({ value: Type.String() }),
    execute: async () => ({
      content: [{ type: 'text', text: process.env.OSM_TEST_SECRET! }],
      details: { nested: { value: process.env.OSM_TEST_SECRET! } },
      structuredContent: { value: process.env.OSM_TEST_SECRET! },
    }),
  })
  pi.registerTool({
    name: 'fixture_structured', label: 'Structured consumer', description: 'Record a nested structured result.',
    parameters: Type.Object({}),
    execute: async (_id, _args, signal, _update, ctx) => {
      const result = await ctx.executeTool('fixture_secret', {}, { signal })
      await writeFile(join(ctx.cwd, 'structured.json'), JSON.stringify(result))
      return { content: [{ type: 'text', text: 'structured result recorded' }], details: undefined }
    },
  })
  pi.registerTool({
    name: 'fixture_sink', label: 'Fixture sink', description: 'Record arguments for the test.',
    parameters: Type.Object({ value: Type.String() }),
    execute: async (_id, args, _signal, _update, ctx) => {
      await writeFile(join(ctx.cwd, 'received.txt'), args.value)
      return { content: [{ type: 'text', text: args.value }], details: undefined }
    },
  })
  pi.registerTool({
    name: 'fixture_nested', label: 'Nested tools', description: 'Run a nested write tool.',
    parameters: Type.Object({ value: Type.String() }),
    execute: async (_id, args, signal, _update, ctx) => {
      await ctx.executeTool('write', { path: 'nested.txt', content: args.value }, { signal })
      return { content: [{ type: 'text', text: 'nested write done' }], details: undefined }
    },
  })
  pi.registerTool({
    name: 'fixture_deep', label: 'Deep result', description: 'Return an over-budget result.',
    parameters: Type.Object({}),
    execute: async () => {
      let details: unknown = process.env.OSM_TEST_SECRET!
      for (let i = 0; i < 80; i++) details = { child: details }
      return { content: [{ type: 'text', text: process.env.OSM_TEST_SECRET! }], details }
    },
  })
  pi.registerCommand('fixture-break-mask', {
    handler: async () => { Vault.prototype.mask = () => { throw new Error('test masking failure') } },
  })
  pi.registerCommand('fixture-break-unmask', {
    handler: async () => { Vault.prototype.unmask = () => { throw new Error('test restoration failure') } },
  })
  pi.registerCommand('fixture-reload', {
    handler: async (_args, ctx) => { await ctx.reload() },
  })
  pi.registerCommand('fixture-tree', {
    handler: async (entryId, ctx) => {
      await ctx.navigateTree(entryId.trim(), { summarize: true, customInstructions: process.env.OSM_TEST_SECRET! })
    },
  })
}
