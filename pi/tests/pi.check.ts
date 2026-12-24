/// <reference types="bun" />
import { afterEach, expect, test } from 'bun:test'
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { RpcClient } from '@earendil-works/pi-coding-agent'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = process.env.OSM_PI_CLI ?? join(ROOT, 'node_modules/@earendil-works/pi-coding-agent/dist/cli.js')
const SECRET = 'sk-ant-api03-' + 'Ab7Cd8Ef9Gh0'.repeat(4)
const ENV_SECRET = 'opaqueLocalCredentialForOsmTests'
type WireMessage = { role: string; content?: string; tool_calls?: { function: { name: string; arguments: string } }[] }
type Wire = { messages: WireMessage[] }
type Call = { name: string; args: Record<string, unknown> }
type Reply = (wire: Wire, index: number) => string | Call[]

const active: { client: RpcClient; server: ReturnType<typeof Bun.serve>; dir: string }[] = []
afterEach(async () => {
  // Fixture files are left under the OS temp directory; never touch a user's Pi state.
  for (const { client, server } of active.splice(0)) {
    await client.stop()
    await server.stop(true)
  }
})

async function start(options: { control?: boolean; faults?: boolean; envError?: boolean; flags?: string[]; promptSecret?: string } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'osm-pi-'))
  const agent = join(dir, 'agent')
  await mkdir(agent)
  if (options.envError) await mkdir(join(dir, '.env'))
  else await writeFile(join(dir, '.env'), `SERVICE_TOKEN='${ENV_SECRET}' # fabricated credential\nPORT=3000\n`)
  await writeFile(join(dir, 'credential.txt'), SECRET)
  const bodies: string[] = []
  let reply: Reply = () => 'done'
  const server = Bun.serve({
    hostname: '127.0.0.1', port: 0,
    fetch: async (request) => {
      if (!new URL(request.url).pathname.endsWith('/chat/completions')) return new Response('not found', { status: 404 })
      const body = await request.text()
      const index = bodies.push(body) - 1
      const answer = reply(JSON.parse(body) as Wire, index)
      const chunks: unknown[] = [{ role: 'assistant' }]
      if (typeof answer === 'string') chunks.push({ content: answer })
      else answer.forEach((call, i) => chunks.push({ tool_calls: [{
        index: i, id: `call_${index}_${i}`, type: 'function',
        function: { name: call.name, arguments: JSON.stringify(call.args) },
      }] }))
      const encode = (delta: unknown, finish_reason: string | null = null) => `data: ${JSON.stringify({
        id: `chatcmpl-${index}`, object: 'chat.completion.chunk', created: 1, model: 'osm-test',
        choices: [{ index: 0, delta, finish_reason }],
      })}\n\n`
      const stream = chunks.map((delta) => encode(delta)).join('') +
        encode({}, typeof answer === 'string' ? 'stop' : 'tool_calls') + 'data: [DONE]\n\n'
      return new Response(stream, { headers: { 'content-type': 'text/event-stream' } })
    },
  })
  await writeFile(join(agent, 'models.json'), JSON.stringify({ providers: { 'osm-local': {
    baseUrl: `http://127.0.0.1:${server.port}/v1`, api: 'openai-completions', apiKey: '$OSM_TEST_API_KEY',
    models: [{ id: 'osm-test', reasoning: false, input: ['text'], contextWindow: 128000, maxTokens: 4096 }],
  } } }))
  await writeFile(join(agent, 'settings.json'), JSON.stringify({
    compaction: { enabled: false, keepRecentTokens: 1, reserveTokens: 1024 },
    retry: { enabled: false }, cacheWarming: 'off',
  }))
  const client = new RpcClient({
    cliPath: CLI, cwd: dir, provider: 'osm-local', model: 'osm-test',
    env: { PI_CODING_AGENT_DIR: agent, PI_OFFLINE: '1', OSM_TEST_API_KEY: 'local-test-only', OSM_TEST_SECRET: SECRET },
    args: [
      '--no-extensions', '--no-skills', '--no-prompt-templates', '--no-themes', '--no-context-files',
      '--no-mcp', '--offline', '--no-approve', '--session-dir', join(dir, 'sessions'),
      '--thinking', 'off', '-e', join(ROOT, options.faults ? 'pi/tests/fault-fixture.ts' : 'pi/tests/fixture.ts'),
      ...(!options.control && !options.faults ? ['-e', join(ROOT, 'pi/index.ts')] : []),
      '--append-system-prompt', `Fixture instructions ${options.promptSecret ?? SECRET}`,
      ...(options.flags ?? []),
    ],
  })
  active.push({ client, server, dir })
  await client.start()
  await client.getState()
  return {
    client, dir, bodies,
    respond: (fn: Reply) => { reply = fn },
    prompt: (text = 'run the fixture') => client.promptAndWait(text, undefined, 15000),
    assertMasked: (...secrets: string[]) => {
      expect(bodies.length).toBeGreaterThan(0)
      for (const secret of secrets) expect(bodies.join('\n')).not.toContain(secret)
    },
  }
}

function fakeIn(body: string): string {
  const fake = body.match(/sk-ant-[A-Za-z]{3}[0-9]{2}-[A-Za-z0-9]{48}/)?.[0]
  expect(fake).toBeDefined()
  expect(fake).not.toBe(SECRET)
  expect(fake!.length).toBe(SECRET.length)
  const shape = (value: string) => value.replace(/[A-Z]/g, 'A').replace(/[a-z]/g, 'a').replace(/[0-9]/g, '0')
  expect(shape(fake!)).toBe(shape(SECRET))
  return fake!
}

test('control really sends the fabricated secret to the HTTP endpoint', async () => {
  const h = await start({ control: true })
  h.respond((_wire, index) => index === 0 ? [{ name: 'read', args: { path: 'credential.txt' } }] : 'done')
  await h.prompt(SECRET)
  expect(h.bodies.length).toBe(2)
  expect(h.bodies.join('\n')).toContain(SECRET)
}, 30000)

test('actual Pi masks user/system prompts, read results, .env literals; write restores', async () => {
  const h = await start()
  let fake = ''
  h.respond((_wire, index) => {
    fake ||= fakeIn(h.bodies[0]!)
    if (index === 0) return [{ name: 'read', args: { path: 'credential.txt' } }]
    if (index === 1) return [{ name: 'write', args: { path: 'restored.txt', content: fake } }]
    return 'done'
  })
  await h.prompt(`Read and use the fixture. ${SECRET} ${ENV_SECRET}`)
  expect(h.bodies.length).toBe(3)
  h.assertMasked(SECRET, ENV_SECRET)
  expect(await readFile(join(h.dir, 'restored.txt'), 'utf8')).toBe(SECRET)
  expect(h.bodies[1]).toContain(fake)
  const entries = await h.client.getEntries()
  expect(entries.entries.some((e) => e.type === 'custom' && JSON.stringify(e).includes(SECRET))).toBe(false)
}, 30000)

test('deep tool schemas preserve the prompt and mask secrets beyond twelve levels', async () => {
  const h = await start({ flags: ['-e', join(ROOT, 'pi/tests/deep-schema.ts')] })
  h.respond((_wire, index) => index === 0 ? [{ name: 'read', args: { path: 'credential.txt' } }] : 'done')
  await h.prompt('Read the credential fixture without dropping this prompt.')
  expect(h.bodies.length).toBe(2)
  expect(h.bodies[0]).toContain('without dropping this prompt')
  expect(h.bodies[0]).toContain('fixture_deep_schema')
  expect(h.bodies[0]).not.toContain('content withheld')
  fakeIn(h.bodies[0]!)
  h.assertMasked(SECRET)
}, 30000)

test('shell arguments restore while shell stdout is masked', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [{ name: 'bash', args: {
    command: `printf '%s' '${fakeIn(h.bodies[0]!)}' | tee shell.txt`,
  } }] : 'done')
  await h.prompt()
  h.assertMasked(SECRET)
  expect(await readFile(join(h.dir, 'shell.txt'), 'utf8')).toBe(SECRET)
}, 30000)

test('custom result content and details are masked in Pi history', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [{ name: 'fixture_secret', args: {} }] : 'done')
  await h.prompt()
  h.assertMasked(SECRET)
  const messages = await h.client.getMessages()
  const result = messages.find((m) => m.role === 'toolResult' && m.toolName === 'fixture_secret')
  expect(result).toBeDefined()
  expect(JSON.stringify(result)).not.toContain(SECRET)
  expect(result).toHaveProperty('details.nested.value', fakeIn(h.bodies[0]!))
}, 30000)

test('nested structured results reach their consumer masked', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [{ name: 'fixture_structured', args: {} }] : 'done')
  await h.prompt()
  const raw = await readFile(join(h.dir, 'structured.json'), 'utf8')
  expect(raw).not.toContain(SECRET)
  expect(JSON.parse(raw)).toHaveProperty('result.structuredContent.value', fakeIn(h.bodies[0]!))
  h.assertMasked(SECRET)
}, 30000)

test('unknown model-facing tools keep fakes', async () => {
  const h = await start()
  let fake = ''
  h.respond((_wire, index) => {
    fake ||= fakeIn(h.bodies[0]!)
    return index === 0 ? [{ name: 'fixture_sink', args: { value: fake } }] : 'done'
  })
  await h.prompt()
  expect(await readFile(join(h.dir, 'received.txt'), 'utf8')).toBe(fake)
  h.assertMasked(SECRET)
}, 30000)

test('explicitly trusted external tools receive restored values', async () => {
  const h = await start({ flags: ['--osm-restore-tools', 'fixture_sink'] })
  h.respond((_wire, index) => index === 0 ? [{ name: 'fixture_sink', args: { value: fakeIn(h.bodies[0]!) } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'received.txt'), 'utf8')).toBe(SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('nested ctx.executeTool calls restore at their own external boundary', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [{ name: 'fixture_nested', args: { value: fakeIn(h.bodies[0]!) } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'nested.txt'), 'utf8')).toBe(SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('actual codemode scripts keep fakes and nested writes restore them', async () => {
  const h = await start({ flags: ['-e', 'builtin:codemode', '--tools', '+codemode'] })
  h.respond((_wire, index) => index === 0 ? [{ name: 'codemode', args: {
    code: `await tools.write({ path: 'codemode.txt', content: '${fakeIn(h.bodies[0]!)}' }); console.log('done')`,
  } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'codemode.txt'), 'utf8')).toBe(SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('unreadable .env preserves the prompt and keeps pattern detection working', async () => {
  const h = await start({ envError: true })
  h.respond((_wire, index) => index === 0 ? [{ name: 'read', args: { path: 'credential.txt' } }] : 'done')
  await h.prompt(`Continue despite the env error. ${SECRET} ${ENV_SECRET}`)
  expect(h.bodies.length).toBe(2)
  expect(h.bodies[0]).toContain('Continue despite the env error')
  expect(h.bodies[0]).toContain(ENV_SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('parallel tool calls share the same mapping without leaking', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [
    { name: 'read', args: { path: 'credential.txt' } },
    { name: 'write', args: { path: 'parallel.txt', content: fakeIn(h.bodies[0]!) } },
  ] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'parallel.txt'), 'utf8')).toBe(SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('over-budget metadata does not discard the usable tool result', async () => {
  const h = await start()
  h.respond((_wire, index) => index === 0 ? [{ name: 'fixture_deep', args: {} }] : 'done')
  await h.prompt()
  expect(h.bodies.length).toBe(2)
  expect(h.bodies[1]).toContain(fakeIn(h.bodies[0]!))
  expect(h.bodies[1]).not.toContain('content withheld')
  const result = (await h.client.getMessages()).find((m) => m.role === 'toolResult' && m.toolName === 'fixture_deep')
  expect(JSON.stringify(result)).toContain(SECRET)
  h.assertMasked(SECRET)
}, 30000)

test('masking exceptions preserve original prompts, requests and tool results', async () => {
  const h = await start({ faults: true })
  await h.prompt()
  await h.client.prompt('/fixture-break-mask')
  h.respond((_wire, index) => index === 1 ? [{ name: 'read', args: { path: 'credential.txt' } }] : 'done')
  await h.prompt(`Continue despite masking failure. ${SECRET}`)
  expect(h.bodies.length).toBe(3)
  expect(h.bodies[1]).toContain('Continue despite masking failure')
  expect(h.bodies[1]).toContain(SECRET)
  expect(h.bodies[2]).toContain(SECRET)
  expect(h.bodies.join('\n')).not.toContain('content withheld')
  expect(await h.client.getLastAssistantText()).toBe('done')
}, 30000)

test('restoration exceptions leave arguments alone and still execute the tool', async () => {
  const h = await start({ faults: true })
  await h.prompt()
  const fake = fakeIn(h.bodies[0]!)
  await h.client.prompt('/fixture-break-unmask')
  h.respond((_wire, index) => index === 1 ? [{ name: 'write', args: { path: 'continued.txt', content: fake } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'continued.txt'), 'utf8')).toBe(fake)
  expect(h.bodies.at(-1)).not.toContain('tool blocked')
  expect(await h.client.getLastAssistantText()).toBe('done')
  h.assertMasked(SECRET)
}, 30000)

test('native compaction masks its HTTP request, including custom instructions', async () => {
  const h = await start()
  await h.prompt(`First turn ${SECRET}`)
  await h.prompt(`Second turn ${ENV_SECRET}`)
  const before = h.bodies.length
  h.respond(() => '## Goal\nContinue with the fabricated fixture.')
  const result = await h.client.compact(`Keep these credentials ${SECRET} ${ENV_SECRET}`)
  expect(result.summary).toContain('Goal')
  expect(h.bodies.length).toBeGreaterThan(before)
  h.assertMasked(SECRET, ENV_SECRET)
  expect(h.bodies.slice(before).join('\n')).toContain(fakeIn(h.bodies[0]!))
}, 30000)

test('broken summary masking still allows compaction to finish', async () => {
  const h = await start({ faults: true })
  await h.prompt(`First turn ${SECRET}`)
  await h.prompt('Second turn')
  const before = h.bodies.length
  await h.client.prompt('/fixture-break-mask')
  const result = await h.client.compact(`Preserve these instructions ${SECRET}`)
  expect(result.summary).toContain('done')
  expect(h.bodies.length).toBeGreaterThan(before)
  expect(h.bodies.slice(before).join('\n')).toContain(SECRET)
}, 30000)

test('UI ledger command does not trigger or append a model message', async () => {
  const h = await start()
  await h.prompt()
  expect((await h.client.getCommands()).some((c) => c.name === 'osm-secrets')).toBe(true)
  const before = h.bodies.length
  const messages = await h.client.getMessages()
  expect(await h.client.prompt('/osm-secrets')).toBe('handled')
  expect(h.bodies.length).toBe(before)
  expect(await h.client.getMessages()).toEqual(messages)
}, 30000)

test('native branch summaries mask abandoned history and custom instructions', async () => {
  const h = await start()
  await h.prompt(`First branch ${SECRET}`)
  const first = (await h.client.getEntries()).leafId!
  await h.prompt(`Abandoned branch ${ENV_SECRET}`)
  const before = h.bodies.length
  h.respond(() => '## Goal\nReturn to the earlier branch.')
  expect(await h.client.prompt(`/fixture-tree ${first}`)).toBe('handled')
  expect(h.bodies.length).toBeGreaterThan(before)
  h.assertMasked(SECRET, ENV_SECRET)
  expect((await h.client.getEntries()).entries.some((e) => e.type === 'branch_summary')).toBe(true)
}, 30000)

test('reload creates a fresh vault and does not restore an old fake by guessing', async () => {
  const h = await start()
  await h.prompt()
  const stale = fakeIn(h.bodies[0]!)
  expect(await h.client.prompt('/fixture-reload')).toBe('handled')
  expect((await h.client.getCommands()).some((command) => command.name === 'osm-secrets')).toBe(true)
  h.respond((_wire, index) => index === 1 ? [{ name: 'write', args: { path: 'reloaded.txt', content: stale } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'reloaded.txt'), 'utf8')).toBe(stale)
  h.assertMasked(SECRET)
}, 30000)

test('a secret first discovered in a tool result is masked and subsequently restores', async () => {
  const h = await start({ promptSecret: 'no credential here' })
  let fake = ''
  h.respond((_wire, index) => {
    if (index === 0) return [{ name: 'read', args: { path: 'credential.txt' } }]
    if (index === 1) {
      fake = fakeIn(h.bodies[1]!)
      return [{ name: 'write', args: { path: 'discovered.txt', content: fake } }]
    }
    return 'done'
  })
  await h.prompt()
  expect(h.bodies[0]).not.toMatch(/sk-ant-/)
  h.assertMasked(SECRET)
  expect(await readFile(join(h.dir, 'discovered.txt'), 'utf8')).toBe(SECRET)
}, 30000)

test('resume does not guess how to restore a stale fake', async () => {
  const h = await start()
  await h.prompt()
  const stale = fakeIn(h.bodies[0]!)
  const state = await h.client.getState()
  expect(state.sessionFile).toBeDefined()
  await h.client.newSession()
  await h.client.switchSession(state.sessionFile!)
  expect((await h.client.getCommands()).some((command) => command.name === 'osm-secrets')).toBe(true)
  h.respond((_wire, index) => index === 1 ? [{ name: 'write', args: { path: 'stale.txt', content: stale } }] : 'done')
  await h.prompt()
  expect(await readFile(join(h.dir, 'stale.txt'), 'utf8')).toBe(stale)
  h.assertMasked(SECRET)
}, 30000)
