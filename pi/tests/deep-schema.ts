import type { ExtensionAPI } from '@earendil-works/pi-coding-agent'
import { Type } from 'typebox'

/** Same container nesting as sandbox_fanout's scenarios/environment schema. */
export default function deepSchema(pi: ExtensionAPI) {
  pi.registerTool({
    name: 'fixture_deep_schema', label: 'Deep schema', description: 'Exercise a realistic nested tool declaration.',
    parameters: Type.Object({
      scenarios: Type.Array(Type.Object({
        environment: Type.Array(Type.Object({
          name: Type.String(),
          value: Type.String({ description: process.env.OSM_TEST_SECRET! }),
        })),
      })),
    }),
    execute: async () => ({ content: [{ type: 'text', text: 'done' }], details: undefined }),
  })
}
