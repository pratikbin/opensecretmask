import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import {
  compact,
  generateBranchSummary,
  type ExtensionAPI,
  type ExtensionContext,
} from '@earendil-works/pi-coding-agent'

import { scanValues } from '../hooks/detect'
import { looksLikeSecret, MIN_SECRET_LEN, parseEnv } from '../hooks/env'
import { Vault } from '../hooks/vault'
import { walk } from '../hooks/vault/walk'

// Pi wraps nested tool schemas in transcript/request envelopes. Twelve levels is
// too shallow for ordinary tools such as sandbox_fanout; keep a bounded 64 instead.
const MAX_PI_DEPTH = 64
const EXTERNAL_TOOLS = ['read', 'bash', 'powershell', 'edit', 'write', 'grep', 'find', 'ls']

export default function osm(pi: ExtensionAPI) {
  let vault = new Vault()

  pi.registerFlag('osm-restore-tools', {
    description: 'Additional trusted external tools whose arguments may receive real credentials (comma-separated). Never add model-facing tools.',
    type: 'string',
    default: '',
  })

  const mask = <T>(value: T, where: string): T => {
    try {
      return walk(value, (text) => vault.mask(text, where), 0, MAX_PI_DEPTH)
    } catch {
      // Masking is best effort: preserve the original work, even if it contains a secret.
      return value
    }
  }

  const status = (ctx: ExtensionContext) => {
    try {
      if (!ctx.hasUI) return
      const { secrets, masked, restored } = vault.stats
      ctx.ui.setStatus('osm', `osm: ${secrets} secrets · ${masked} masked · ${restored} restored`)
    } catch {
      // UI failures must not affect model requests or tool execution.
    }
  }

  pi.on('session_start', async (_event, ctx) => {
    // A new session/reload gets a new map. Nothing writes secrets into Pi's session metadata.
    vault = new Vault()
    for (const file of ['.env', '.env.local']) {
      try {
        const path = resolve(ctx.cwd, file)
        const text = await readFile(path, 'utf8')
        for (const [key, value] of parseEnv(text)) {
          if (value.length >= MIN_SECRET_LEN && (looksLikeSecret(key) || scanValues(value).size > 0)) {
            vault.register(value, { file: path, key })
          }
        }
      } catch {
        // Missing/unreadable env files cost exact-match coverage, never the user's turn.
      }
    }
    status(ctx)
  })

  pi.on('tool_call', (event) => {
    try {
      const trusted = new Set([
        ...EXTERNAL_TOOLS,
        ...String(pi.getFlag('osm-restore-tools') ?? '').split(',').map((s) => s.trim()).filter(Boolean),
      ])
      // Unknown tools may call another model. Keep their fakes, including codemode scripts;
      // nested ctx.executeTool calls restore at their own external-tool boundary.
      const input = trusted.has(event.toolName)
        ? walk(event.input, (text) => vault.unmask(text), 0, MAX_PI_DEPTH)
        : mask(event.input, `tool:${event.toolName}`)
      Object.assign(event.input, input)
    } catch {
      // Leave the original arguments alone; osm must never block tool execution.
    }
  })

  pi.on('tool_result', (event, ctx) => {
    const result = mask({
      content: event.content,
      details: event.details,
      structuredContent: event.structuredContent,
    }, `tool:${event.toolName}`)
    status(ctx)
    return result
  })

  pi.on('context_with_system', (event, ctx) => {
    const messages = mask(event.messages, 'context')
    status(ctx)
    return { messages }
  })

  // Forced system prompts and provider conversion happen after the context event.
  pi.on('before_provider_request', (event) => mask(event.payload, 'provider'))

  // Summary requests bypass ordinary agent hooks. Use Pi's native summarizers
  // with best-effort masking, and fall back to the native path if our work fails.
  const summaryStream = (ctx: ExtensionContext): NonNullable<Parameters<typeof compact>[7]> =>
    (model, context, options) => ctx.modelRegistry.streamSimple(model, mask(context, 'summary'), options)

  pi.on('session_before_compact', async (event, ctx) => {
    try {
      if (!ctx.model) return
      const result = await compact(
        event.preparation, ctx.model, undefined, undefined, event.customInstructions,
        event.signal, undefined, summaryStream(ctx),
      )
      return { compaction: { ...result, summary: mask(result.summary, 'summary') } }
    } catch {
      // Returning nothing lets Pi continue with its default compaction.
    }
  })

  pi.on('session_before_tree', async (event, ctx) => {
    if (!event.preparation.userWantsSummary) return
    try {
      if (!ctx.model) return
      const result = await generateBranchSummary(event.preparation.entriesToSummarize, {
        model: ctx.model,
        signal: event.signal,
        customInstructions: event.preparation.customInstructions,
        replaceInstructions: event.preparation.replaceInstructions,
        streamFn: summaryStream(ctx),
      })
      if (!result.summary || result.error || result.aborted) return
      return { summary: {
        summary: mask(result.summary, 'summary'),
        usage: result.usage,
        details: { readFiles: result.readFiles ?? [], modifiedFiles: result.modifiedFiles ?? [] },
      } }
    } catch {
      // Returning nothing leaves navigation and summarization to Pi.
    }
  })

  pi.registerCommand('osm-secrets', {
    description: 'Show the session masking ledger in the UI, never in model context.',
    handler: async (_args, ctx) => {
      if (!ctx.hasUI) return
      const rows = vault.ledger().map((entry, i) =>
        `${i + 1}. ${entry.rule} · ${entry.where.slice(0, 100)} · ${entry.masked} masked · ${entry.restored} restored`,
      )
      ctx.ui.notify(rows.length ? rows.join('\n') : 'osm: no secrets masked yet.', 'info')
    },
  })
}
