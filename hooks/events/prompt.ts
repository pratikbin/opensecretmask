import type { On } from 'claude-code'

import { guard } from '../policy/budget'
import { statusLine } from '../status'
import type { Vault } from '../vault'

const DROP =
  'osm: dropped. The prompt could not be masked, so it was not sent to the model.'

const CONSUMED =
  'osm: consumed. The delivery could not be masked, so it was not queued.'

/**
 * The prompt-side channels, all outbound.
 *
 * `prompt.submit`   what the person typed, plus any context blocks attached.
 * `prompt.context`  the blocks on the first user message. `claudeMd` lives
 *                   here, which is where the instruction files reach the
 *                   model. Without this hook CLAUDE.md goes through unmasked.
 * `prompt.section`  the named sections of the system prompt, `memory` among
 *                   them.
 * `skill.prompt`    a skill's expanded prompt. Skill bodies are files on
 *                   disk, and one of them reaching the model goes through
 *                   here rather than through `prompt.context`.
 * `session.receive` a delivery before it is queued: a relay event, a peer's
 *                   message, a Remote Control prompt. An inbound prompt path
 *                   that never passes `prompt.submit`.
 *
 * Each guards only its own masking. Wrapping the `next()` call instead would
 * charge every hook beneath us to our budget and drop the user's prompt when
 * some other plugin is slow.
 */
export function registerPrompt(on: On, vault: Vault) {
  on('prompt.submit', ($, e, next) => {
    const masked = guard(
      () => ({
        text: vault.mask(e.text, 'prompt'),
        context: e.context?.map((block) => vault.mask(block, 'prompt')),
      }),
      () => undefined,
    )
    if (masked === undefined) return { drop: DROP }
    const line = statusLine(vault.stats)
    if (line) $.ui.status(line)
    return next({ ...e, ...masked })
  }).catch(() => ({ drop: DROP }))

  // A skill's own text, which `prompt.context` never sees.
  on('skill.prompt', ($, e, next) => {
    // No drop on this channel: the engine's answer is a prompt, so refusing
    // means handing back the empty one rather than the unmasked one.
    const text = guard(() => vault.mask(e.text, `skill:${e.skill}`), () => '')
    return next({ ...e, text })
  }).catch(($, e, next) => next({ ...e, text: '' }))

  // Queued, transcribed and read by the model, all without `prompt.submit`.
  on('session.receive', ($, e, next) => {
    const text = guard(
      () => vault.mask(e.text, `receive:${e.origin.kind}`),
      () => undefined,
    )
    if (text === undefined) return { consumed: CONSUMED }
    return next({ ...e, text })
  }).catch(() => ({ consumed: CONSUMED }))

  on('prompt.context', async ($, e, next) => {
    const { blocks } = await next(e)
    return guard(
      () => ({ blocks: blocks.map((b) => ({ ...b, text: vault.mask(b.text, 'prompt.context') })) }),
      () => ({ blocks: [] }),
    )
  }).catch(() => ({ blocks: [] }))

  // Every section the engine composes, named or not. The CLI's appended prompt
  // and a custom subagent's own prompt join after this hook and stay unmasked:
  // the live wire audit shows both, and no hook carries them.
  on('prompt.compose', async ($, e, next) => {
    const { sections } = await next(e)
    return guard(
      () => ({ sections: sections.map((s) => ({ ...s, text: vault.mask(s.text, 'prompt.compose') })) }),
      () => ({ sections: [] }),
    )
  }).catch(() => ({ sections: [] }))

  // An MCP server's own description of its tool. The input schema is not
  // offered to a hook, so a secret inside a nested schema description stays open.
  on('tool.describe', async ($, e, next) => {
    const out = await next(e)
    return guard(
      () => vault.maskDeep(out, `describe:${e.tool}`),
      () => ({ ...out, description: '' }),
    )
  }).catch(() => ({ description: '' }))

  on('prompt.section', async ($, e, next) => {
    const { text } = await next(e)
    return guard(
      () => ({ text: typeof text === 'string' ? vault.mask(text, 'prompt.section') : text }),
      () => ({ text: null }),
    )
  }).catch(() => ({ text: null }))
}
