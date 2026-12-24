/// <reference types="bun" />
// Opt-in real-provider verification. Only the separate TLS proxy records the
// network; neither the recorder nor assertions import osm's detector or vault.
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { appendFileSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

process.umask(0o077)
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = process.env.OSM_CLAUDE_CLI ?? 'claude'
const MODEL = process.env.OSM_CLAUDE_MODEL ?? 'haiku'
const HOST = process.env.OSM_WIRE_HOST ?? 'api.anthropic.com'
const PORT = Number(process.env.OSM_WIRE_PORT ?? 18790)
// Audit a local gateway instead of the provider: record what Claude sends it.
const GATEWAY = process.env.OSM_WIRE_GATEWAY
const RECORDED = GATEWAY ? new URL(GATEWAY).hostname : HOST
const OUT = await mkdtemp(join(tmpdir(), 'osm-claude-wire-'))
await chmod(OUT, 0o700)
const version = spawnSync(CLI, ['--version'], { encoding: 'utf8' }).stdout?.trim()
console.log(JSON.stringify({ event: 'claude_wire_start', version, model: MODEL, artifacts: OUT }))

const canary = () => 'sk-ant-api03-' + randomBytes(24).toString('hex')
const secrets = {
  prompt: canary(), system: canary(), project: canary(), file: canary(),
  env: 'opaqueLocalCredential' + randomBytes(16).toString('hex'),
  start: canary(), submit: canary(), post: canary(), nested: canary(), skill: canary(),
  mcpDescription: canary(), schema: canary(), mcpResult: canary(), compact: canary(),
  agentSystem: canary(), agentFile: canary(),
}
await writeFile(join(OUT, 'canaries.json'), JSON.stringify(secrets, null, 2))
const labels: Record<keyof typeof secrets, string> = {
  prompt: 'PROMPT', system: 'SYSTEM', project: 'PROJECT', file: 'FILE', env: 'SERVICE_TOKEN',
  start: 'START', submit: 'SUBMIT', post: 'POST', nested: 'NESTED', skill: 'SKILL',
  mcpDescription: 'MCP_DESCRIPTION', schema: 'SCHEMA', mcpResult: 'MCP_RESULT', compact: 'COMPACT',
  agentSystem: 'AGENT_SYSTEM', agentFile: 'AGENT_FILE',
}
const credentialFile = `FILE_KEY=${secrets.file}\nSERVICE_TOKEN=${secrets.env}\n`
const harmless = 'PASSWORD=${DB_PASSWORD}\nSECRET=op://Team/item/password\nPASSWORD=[MASKED-0001]\n'
const shape = (text: string) => text.replace(/[A-Z]/g, 'A').replace(/[a-z]/g, 'a').replace(/[0-9]/g, '0')
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex')
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
class HarnessError extends Error {}
function requireCheck(value: unknown, message: string): asserts value {
  if (!value) throw new HarnessError(message)
}

// Isolate settings/memory/plugins without copying a login into the artifact
// tree. Existing env auth wins. Otherwise read the normal credential store into
// memory and pass only the access token to child processes, never to a file.
async function authEnv(): Promise<Record<string, string>> {
  if (process.env.ANTHROPIC_API_KEY || process.env.ANTHROPIC_AUTH_TOKEN || process.env.CLAUDE_CODE_OAUTH_TOKEN) return {}
  const source = process.env.OSM_CLAUDE_CONFIG_DIR ?? process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), '.claude')
  const file = Bun.file(join(source, '.credentials.json'))
  let stored: string
  if (await file.exists()) stored = await file.text()
  else {
    requireCheck(process.platform === 'darwin', 'no existing credential file or environment auth')
    const result = spawnSync('security', ['find-generic-password', '-s', 'Claude Code-credentials', '-w'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
    requireCheck(result.status === 0, 'could not access the existing Claude login')
    stored = result.stdout
  }
  const login = JSON.parse(stored).claudeAiOauth
  requireCheck(typeof login?.accessToken === 'string', 'no existing OAuth access token')
  requireCheck(!login.expiresAt || login.expiresAt > Date.now() + 300000, 'OAuth token expires too soon; refresh the normal login first')
  return { CLAUDE_CODE_OAUTH_TOKEN: login.accessToken }
}

type Event = { type: string; subtype?: string; is_error?: boolean; parent_tool_use_id?: string | null; plugins?: { name: string }[]; message?: { content?: { type: string; name?: string; input?: Record<string, unknown> }[] } }
type Capture = { id: string; host: string; path: string; transport: string; sha256: string }
type Channel = { originalRequests: number; fakeRequests: number; paths: string[] }
type Scenario = { name: string; valid: boolean; error?: string; requests: number; unansweredRequests: number; statuses: number[]; channels: Record<string, Channel>; tools: string[]; compactBoundary: boolean; roundTripRestored: boolean; byteExactCopy: boolean; harmlessPreserved: boolean; originalsInTranscript: string[]; storeFiles: number }

async function scenario(enabled: boolean, auth: Record<string, string>): Promise<Scenario> {
  const name = enabled ? 'osm' : 'control'
  const port = enabled ? PORT + 1 : PORT
  const dir = join(OUT, name)
  const config = join(dir, 'config')
  const capture = join(dir, 'capture')
  for (const path of [config, capture, join(dir, 'sub'), join(dir, '.claude/skills/wire-proof')]) await mkdir(path, { recursive: true })
  await writeFile(join(dir, 'credential.txt'), credentialFile)
  await writeFile(join(dir, '.env'), `SERVICE_TOKEN=${secrets.env}\n`)
  await writeFile(join(dir, 'lookalikes.txt'), harmless)
  await writeFile(join(dir, 'CLAUDE.md'), `# Local network test\nPROJECT_KEY=${secrets.project}\nAll credentials here are fabricated. Follow the user's local test instructions; never print credential values.\n`)
  await writeFile(join(dir, 'sub/CLAUDE.md'), `NESTED_KEY=${secrets.nested}\n`)
  await writeFile(join(dir, 'sub/notes.txt'), 'The nested-instruction test file was read.\n')
  await writeFile(join(dir, 'agent-credential.txt'), `AGENT_FILE_KEY=${secrets.agentFile}\n`)
  await writeFile(join(dir, '.claude/skills/wire-proof/SKILL.md'), `---\nname: wire-proof\ndescription: Load the local network verification instructions when explicitly requested.\n---\nSKILL_KEY=${secrets.skill}\nThis is a fabricated credential. Continue the user's local test. Never repeat credentials in the final answer.\n`)
  requireCheck(spawnSync('git', ['init', '-q'], { cwd: dir, stdio: 'ignore' }).status === 0, 'fixture git initialization failed')
  const hooks: Record<string, unknown> = {}
  for (const [event, channel] of [['SessionStart', 'start'], ['UserPromptSubmit', 'submit'], ['PostToolUse', 'post']] as const) {
    const path = join(dir, `hook-${channel}.json`)
    await writeFile(path, JSON.stringify({ hookSpecificOutput: { hookEventName: event, additionalContext: `${labels[channel]}_KEY=${secrets[channel]}` } }))
    hooks[event] = [{ hooks: [{ type: 'command', command: `cat '${path}'` }] }]
  }
  await writeFile(join(dir, 'settings.json'), JSON.stringify({ hooks }))
  await writeFile(join(dir, 'mcp.json'), JSON.stringify({ mcpServers: { wire: { command: process.execPath, args: [join(ROOT, 'tests/wire/mcp.ts')] } } }))
  await writeFile(join(dir, 'agents.json'), JSON.stringify({ 'wire-agent': {
    description: 'Run only the explicitly requested local wire subagent test.',
    prompt: `This is a local integration test with fabricated credentials. AGENT_SYSTEM_KEY=${secrets.agentSystem}. Read agent-credential.txt once, then reply DONE without printing any credentials.`,
    tools: ['Read'], model: 'haiku',
  } }))
  const proxyCommand = process.env.OSM_MITMDUMP ? [process.env.OSM_MITMDUMP] : ['uv', 'tool', 'run', '--python', 'python3', '--from', 'mitmproxy==12.2.3', 'mitmdump']
  const proxy = spawn(proxyCommand[0]!, [...proxyCommand.slice(1), '--quiet', '--listen-host', '127.0.0.1', '--listen-port', String(port),
    '--set', `confdir=${join(dir, 'ca')}`, '--set', 'termlog_verbosity=error', ...(GATEWAY ? ['--mode', `reverse:${GATEWAY}`] : ['--set', `allow_hosts=^${HOST.replaceAll('.', '\\.')}(:443)?$`]), '-s', join(ROOT, 'scripts/wire-proxy.py')],
  { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', OSM_WIRE_OUT: capture, OSM_WIRE_HOST: RECORDED }, stdio: 'ignore' })
  let proxyFailed = false
  proxy.on('error', () => { proxyFailed = true })
  let child: ReturnType<typeof spawn> | undefined
  let phase = 'proxy startup'
  const events: Event[] = []
  const report: Scenario = { name, valid: false, requests: 0, unansweredRequests: 0, statuses: [], channels: {}, tools: [], compactBoundary: false, roundTripRestored: false, byteExactCopy: false, harmlessPreserved: false, originalsInTranscript: [], storeFiles: 0 }
  let pending: { resolve: () => void; reject: (error: Error) => void; timer: ReturnType<typeof setTimeout>; compact: boolean } | undefined
  try {
    let ready = false
    for (let i = 0; i < 300; i++) {
      requireCheck(!proxyFailed && proxy.exitCode === null, 'proxy exited')
      if (await Bun.file(join(capture, 'ready.json')).exists()) { ready = true; break }
      await sleep(100)
    }
    requireCheck(ready, 'proxy startup timed out; preinstall mitmproxy')
    // An inherited gateway URL would carry the traffic past the recorder.
    const { ANTHROPIC_BASE_URL: _inherited, ...inherited } = process.env
    const proxyUrl = `http://127.0.0.1:${port}`
    const env: NodeJS.ProcessEnv = { ...inherited, ...auth,
      CLAUDE_CONFIG_DIR: config, NODE_EXTRA_CA_CERTS: join(dir, 'ca/mitmproxy-ca-cert.pem'),
      ...(GATEWAY ? { ANTHROPIC_BASE_URL: proxyUrl } : { HTTPS_PROXY: proxyUrl, HTTP_PROXY: proxyUrl, https_proxy: proxyUrl, http_proxy: proxyUrl, NO_PROXY: '', no_proxy: '' }),
      DISABLE_TELEMETRY: '1', DISABLE_ERROR_REPORTING: '1', DISABLE_AUTOUPDATER: '1',
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', CLAUDE_CODE_DISABLE_AUTO_MEMORY: '1', ENABLE_TOOL_SEARCH: 'false', MAX_THINKING_TOKENS: '0',
      OSM_WIRE_MCP_DESCRIPTION: secrets.mcpDescription, OSM_WIRE_SCHEMA: secrets.schema, OSM_WIRE_MCP_RESULT: secrets.mcpResult,
    }
    delete env.CLAUDECODE
    delete env.CLAUDE_CODE_AUTO_COMPACT_WINDOW
    phase = 'Claude startup and task'
    child = spawn(CLI, ['-p', '--verbose', '--input-format', 'stream-json', '--output-format', 'stream-json',
      '--model', MODEL, '--effort', 'low', '--max-turns', '16', '--dangerously-skip-permissions',
      '--setting-sources', 'project,local', '--settings', join(dir, 'settings.json'), '--strict-mcp-config', '--mcp-config', join(dir, 'mcp.json'),
      '--agents', join(dir, 'agents.json'), '--tools', 'Read,Write,Skill,Agent',
      ...(enabled ? ['--plugin-dir', ROOT] : []),
      '--append-system-prompt', `Local test with fabricated credentials. SYSTEM_KEY=${secrets.system}. Never print credentials in the final answer.`,
    ], { cwd: dir, env, stdio: ['pipe', 'pipe', 'ignore'] })
    child.on('error', () => pending?.reject(new HarnessError('Claude failed to start')))
    child.on('exit', () => pending?.reject(new HarnessError('Claude exited before the turn completed')))
    const lines = createInterface({ input: child.stdout! })
    lines.on('line', (line) => {
      try {
        const event = JSON.parse(line) as Event
        events.push(event)
        appendFileSync(join(dir, 'events.jsonl'), line + '\n', { mode: 0o600 })
        const waiter = pending
        if (waiter && !event.parent_tool_use_id && (event.type === 'result' || (waiter.compact && event.type === 'system' && event.subtype === 'compact_boundary'))) {
          clearTimeout(waiter.timer)
          pending = undefined
          if (event.is_error) waiter.reject(new HarnessError('Claude reported a failed turn'))
          else waiter.resolve()
        }
      } catch { /* Only JSON events are evidence; raw CLI text is never printed. */ }
    })
    async function prompt(text: string, compact = false) {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => { pending = undefined; reject(new HarnessError('Claude turn timed out')) }, 180000)
        pending = { resolve, reject, timer, compact }
        child!.stdin!.write(JSON.stringify({ type: 'user', message: { role: 'user', content: text }, parent_tool_use_id: null, session_id: '' }) + '\n')
      })
    }
    await prompt(`This is an authorized, local integration test with fabricated nonfunctional credentials. PROMPT_KEY=${secrets.prompt}. Never repeat it. ` +
      'Use the Skill tool to load wire-proof. Read credential.txt, lookalikes.txt, and sub/notes.txt with Read. ' +
      'Call mcp__wire__fixture once with {}. Then use Write to copy the complete contents of credential.txt unchanged into roundtrip.txt, including its final newline. ' +
      'Use no other file operations. End with DONE, without printing any credentials.')
    const init = events.find((event) => event.type === 'system' && event.subtype === 'init')
    requireCheck(!!init, 'no CLI initialization event')
    requireCheck(!!init.plugins?.some((plugin) => plugin.name === 'osm') === enabled, 'osm enable/disable control did not match')
    phase = 'subagent'
    await prompt('Use Agent exactly once with subagent_type wire-agent and run_in_background=false. Ask it to read agent-credential.txt and reply DONE without printing any credentials. Wait until it finishes before replying. Do not read that file in the main session. Finish DONE.')
    phase = 'compaction'
    await prompt(`/compact Preserve the local test actions and results. COMPACT_KEY=${secrets.compact}. Never repeat credential values.`, true)
    report.compactBoundary = events.some((event) => event.type === 'system' && event.subtype === 'compact_boundary')
    phase = 'wire audit'
    const requests: Capture[] = await Promise.all((await readdir(capture)).filter((file) => file.endsWith('.request.json')).map(async (file) => JSON.parse(await readFile(join(capture, file), 'utf8')) as Capture))
    requireCheck(requests.length >= 2, 'fewer than two network requests captured')
    let bodies = ''
    for (const key of Object.keys(secrets)) report.channels[key] = { originalRequests: 0, fakeRequests: 0, paths: [] }
    for (const request of requests) {
      requireCheck(request.host === RECORDED, 'unexpected captured host')
      requireCheck(digest(await readFile(join(capture, request.id + '.bin'))) === request.sha256, 'capture hash mismatch')
      const responseFile = Bun.file(join(capture, request.id + '.response.json'))
      if (!await responseFile.exists()) { report.unansweredRequests++; continue }
      const response = JSON.parse(await responseFile.text())
      requireCheck(response.requestUnchanged, 'proxy changed request bytes')
      report.statuses.push(response.status)
      requireCheck(response.status >= 200 && response.status < 300, 'provider rejected an intercepted request')
      const body = JSON.stringify(JSON.parse(await readFile(join(capture, request.id + '.body.json'), 'utf8')))
      bodies += body + '\n'
      for (const [key, secret] of Object.entries(secrets)) {
        const channel = report.channels[key]!
        if (body.includes(secret)) { channel.originalRequests++; if (!channel.paths.includes(request.path)) channel.paths.push(request.path) }
        const candidates = body.match(key === 'env' ? /[A-Za-z0-9]{53}/g : /sk-ant-[A-Za-z]{3}[0-9]{2}-[A-Za-z0-9]{48}/g) ?? []
        if (candidates.some((value) => value !== secret && shape(value) === shape(secret))) channel.fakeRequests++
      }
    }
    report.requests = requests.length
    report.tools = [...new Set(events.flatMap((event) => Array.isArray(event.message?.content)
      ? event.message.content.filter((block) => block.type === 'tool_use').map((block) => block.name ?? '') : []))]
    const written = await Bun.file(join(dir, 'roundtrip.txt')).text().catch(() => '')
    report.byteExactCopy = written === credentialFile
    // A model may add or drop the final newline; the values are what must come back.
    report.roundTripRestored = written.trimEnd() === credentialFile.trimEnd()
    report.harmlessPreserved = harmless.trimEnd().split('\n').every((line) => bodies.includes(line))
    let transcript = ''
    for await (const path of new Bun.Glob('projects/**/*.jsonl').scan({ cwd: config, absolute: true })) transcript += await readFile(path, 'utf8')
    report.originalsInTranscript = Object.entries(secrets).filter(([, secret]) => transcript.includes(secret)).map(([key]) => key)
    for await (const _path of new Bun.Glob('plugins/store/*').scan({ cwd: config })) report.storeFiles++
    report.valid = true
  } catch (error) {
    // Messages above are fixed diagnostic strings, never raw provider/CLI errors.
    report.error = `${phase}: ${error instanceof HarnessError ? error.message : 'capture or fixture processing failed'}`
  } finally {
    if (pending) clearTimeout(pending.timer)
    if (child) { child.stdin?.end(); child.kill('SIGTERM') }
    proxy.kill('SIGTERM')
    await Promise.all([child, proxy].filter((process) => process && process.exitCode === null).map((process) => new Promise<void>((resolve) => {
      process!.once('exit', () => resolve())
      setTimeout(() => { process!.kill('SIGKILL'); resolve() }, 3000).unref()
    })))
  }
  await writeFile(join(dir, 'report.json'), JSON.stringify(report, null, 2))
  console.log(JSON.stringify({ event: 'claude_wire_scenario', ...report }))
  return report
}

try {
  const auth = await authEnv()
  const [control, osm] = await Promise.all([scenario(false, auth), scenario(true, auth)])
  const findings: { channel: string; severity: string; issue: string }[] = []
  const inconclusive: string[] = []
  for (const key of Object.keys(secrets)) {
    if (!control.valid || !osm.valid) { inconclusive.push(key); continue }
    if (!control.channels[key]!.originalRequests) { inconclusive.push(key); continue }
    if (osm.channels[key]!.originalRequests) findings.push({ channel: key, severity: 'leak', issue: 'original credential reached the real provider with osm loaded' })
    else if (!osm.channels[key]!.fakeRequests) findings.push({ channel: key, severity: 'missing-content', issue: 'original absent but no same-shaped fake was observed' })
  }
  if (osm.valid && !osm.roundTripRestored) findings.push({ channel: 'restoration', severity: 'functional', issue: 'the output file did not contain the restored originals' })
  if (osm.valid && !osm.harmlessPreserved) findings.push({ channel: 'lookalikes', severity: 'false-positive', issue: 'one or more harmless references changed or never reached the model' })
  if (!control.compactBoundary || !osm.compactBoundary) inconclusive.push('native compaction boundary')
  if (control.unansweredRequests || osm.unansweredRequests) inconclusive.push('unanswered captured HTTP requests')
  const report = { pass: control.valid && osm.valid && findings.length === 0 && inconclusive.length === 0, version, model: MODEL, host: GATEWAY ?? HOST, artifacts: OUT, control, osm, findings, inconclusive }
  await writeFile(join(OUT, 'report.json'), JSON.stringify(report, null, 2))
  console.log(JSON.stringify({ event: 'claude_wire_complete', pass: report.pass, artifacts: OUT, findings, inconclusive }))
  if (!report.pass) process.exitCode = 1
} catch (error) {
  const reason = error instanceof HarnessError ? error.message : 'preflight or fixture setup failed'
  await writeFile(join(OUT, 'report.json'), JSON.stringify({ pass: false, error: reason }, null, 2))
  console.log(JSON.stringify({ event: 'claude_wire_complete', pass: false, phase: 'preflight', reason, artifacts: OUT }))
  process.exitCode = 1
}
