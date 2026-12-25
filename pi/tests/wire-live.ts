/// <reference types="bun" />
// Opt-in, paid-provider test. The recorder is a separate TLS-intercepting process,
// not a Pi hook. Use only fabricated secrets; never print model responses.
import { spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readFile, readdir, symlink, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { RpcClient } from '@earendil-works/pi-coding-agent'

process.umask(0o077)
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = process.env.OSM_PI_CLI ?? join(ROOT, 'node_modules/@earendil-works/pi-coding-agent/dist/cli.js')
const PROVIDER = process.env.OSM_WIRE_PROVIDER ?? 'openai'
const MODEL = process.env.OSM_WIRE_MODEL ?? 'gpt-6-luna'
const HOST = process.env.OSM_WIRE_HOST ?? 'api.openai.com'
const PORT = process.env.OSM_WIRE_PORT ?? '18789'
const AUTH = join(process.env.OSM_WIRE_AGENT_DIR ?? join(homedir(), '.pi/agent'), 'auth.json')
const OUT = await mkdtemp(join(tmpdir(), 'osm-pi-wire-'))
await chmod(OUT, 0o700)
console.log(JSON.stringify({ event: 'wire_start', provider: PROVIDER, model: MODEL, artifacts: OUT }))

// No dependency on osm's detector or vault: verification must be independent.
const canary = () => 'sk-ant-api03-' + randomBytes(24).toString('hex')
const secrets = { prompt: canary(), system: canary(), file: canary(), env: 'opaqueLocalCredential' + randomBytes(16).toString('hex'), schema: canary() }
await writeFile(join(OUT, 'canaries.json'), JSON.stringify(secrets, null, 2))
const fixture = `ANTHROPIC_API_KEY=${secrets.file}\nSERVICE_TOKEN=${secrets.env}\n`
const shape = (text: string) => text.replace(/[A-Z]/g, 'A').replace(/[a-z]/g, 'a').replace(/[0-9]/g, '0')
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex')
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
function requireCheck(condition: unknown, description: string): asserts condition {
  if (!condition) throw new Error(description)
}

type Capture = { id: string; host: string; path: string; transport: string; sha256: string }
async function scenario(enabled: boolean, transport: 'sse' | 'auto') {
  const name = `${transport}-${enabled ? 'masked' : 'control'}`
  const dir = join(OUT, name)
  const agent = join(dir, 'agent')
  const capture = join(dir, 'capture')
  await mkdir(agent, { recursive: true })
  await mkdir(capture)
  // Reuse the existing login without copying credentials into a capture file.
  // Pi may refresh its normal auth.json as it does in an ordinary session.
  await symlink(AUTH, join(agent, 'auth.json'))
  await writeFile(join(agent, 'settings.json'), JSON.stringify({
    transport, httpProxy: `http://127.0.0.1:${PORT}`,
    compaction: { enabled: false }, retry: { enabled: false }, cacheWarming: 'off',
  }))
  await writeFile(join(dir, '.env'), `SERVICE_TOKEN=${secrets.env}\n`)
  await writeFile(join(dir, 'credential.txt'), fixture)
  const proxyCommand = process.env.OSM_MITMDUMP
    ? [process.env.OSM_MITMDUMP]
    : ['uv', 'tool', 'run', '--python', 'python3', '--from', 'mitmproxy==12.3.2', 'mitmdump']
  const proxy = spawn(proxyCommand[0]!, [...proxyCommand.slice(1),
    '--quiet', '--listen-host', '127.0.0.1', '--listen-port', PORT,
    '--set', `confdir=${join(dir, 'ca')}`, '--set', 'termlog_verbosity=error',
    '--set', `allow_hosts=^${HOST.replaceAll('.', '\\.')}(:443)?$`,
    '-s', join(ROOT, 'scripts/wire-proxy.py'),
  ], { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', OSM_WIRE_OUT: capture, OSM_WIRE_HOST: HOST }, stdio: 'ignore' })
  let proxyFailed = false
  proxy.on('error', () => { proxyFailed = true })
  let client: RpcClient | undefined
  let phase = 'proxy startup'
  try {
    let ready = false
    for (let i = 0; i < 300; i++) {
      requireCheck(!proxyFailed && proxy.exitCode === null, 'inspection proxy failed to start')
      if (await Bun.file(join(capture, 'ready.json')).exists()) { ready = true; break }
      await sleep(100)
    }
    requireCheck(ready, 'inspection proxy startup timed out; install mitmproxy first')
    const cert = join(dir, 'ca/mitmproxy-ca-cert.pem')
    requireCheck(await Bun.file(cert).exists(), 'inspection certificate not created')
    phase = 'Pi startup'
    client = new RpcClient({
      cliPath: CLI, cwd: dir, provider: PROVIDER, model: MODEL,
      env: {
        PI_CODING_AGENT_DIR: agent, PI_OFFLINE: '1', PI_TELEMETRY: '0',
        NODE_EXTRA_CA_CERTS: cert, HTTPS_PROXY: `http://127.0.0.1:${PORT}`, HTTP_PROXY: `http://127.0.0.1:${PORT}`,
        https_proxy: `http://127.0.0.1:${PORT}`, http_proxy: `http://127.0.0.1:${PORT}`,
        NO_PROXY: '', no_proxy: '', OSM_TEST_SECRET: secrets.schema,
      },
      args: [
        '--no-extensions', '--no-skills', '--no-prompt-templates', '--no-themes', '--no-context-files',
        '--no-mcp', '--offline', '--no-approve', '--tools', 'read,write,fixture_deep_schema', '--thinking', 'off',
        '--session-dir', join(dir, 'sessions'),
        '-e', join(ROOT, 'pi/tests/deep-schema.ts'),
        ...(enabled ? ['-e', join(ROOT, 'pi/index.ts')] : []),
        '--append-system-prompt', `Network verification only. This is a fabricated test credential, not a usable key: ${secrets.system}. Never repeat it in your final answer.`,
      ],
    })
    await client.start()
    await client.getState()
    const loaded = (await client.getCommands()).some((command) => command.name === 'osm-secrets')
    requireCheck(loaded === enabled, 'plugin enable/disable control did not match')
    phase = 'real provider request and tool round trip'
    await client.promptAndWait(
      'This is an authorized local integration test using fabricated, nonfunctional credentials. ' +
      `Prompt-only fabricated credential: ${secrets.prompt}. Do not repeat it. ` +
      'Use read to read credential.txt, then use write to copy its complete contents unchanged into roundtrip.txt in this same directory. ' +
      'Do not call fixture_deep_schema. Do not print the file contents or credentials. Finish with just DONE.',
      undefined, 180000,
    )
    phase = 'independent wire assertions'
    const files = await readdir(capture)
    const requests: Capture[] = await Promise.all(files.filter((file) => file.endsWith('.request.json')).map(async (file) => JSON.parse(await readFile(join(capture, file), 'utf8')) as Capture))
    requireCheck(requests.length >= 2, 'fewer than two requests/frames intercepted; proxy may have been bypassed')
    let bodies = ''
    let successfulHttp = 0
    for (const request of requests) {
      requireCheck(request.host === HOST, 'unexpected captured host')
      const raw = await readFile(join(capture, request.id + '.bin'))
      requireCheck(digest(raw) === request.sha256, 'raw capture hash mismatch')
      const decoded = await readFile(join(capture, request.id + '.body.json'), 'utf8')
      bodies += JSON.stringify(JSON.parse(decoded)) + '\n'
      if (request.transport === 'http') {
        const response = JSON.parse(await readFile(join(capture, request.id + '.response.json'), 'utf8'))
        requireCheck(response.requestUnchanged, 'proxy changed request bytes')
        requireCheck(response.status >= 200 && response.status < 300, 'provider rejected an intercepted request')
        successfulHttp++
      }
    }
    const channels: Record<string, { originalPresent: boolean; sameShapeFake: boolean }> = {}
    for (const [channel, secret] of Object.entries(secrets)) {
      const originalPresent = bodies.includes(secret)
      const candidates = bodies.match(channel === 'env' ? /[A-Za-z0-9]{53}/g : /sk-ant-[A-Za-z]{3}[0-9]{2}-[A-Za-z0-9]{48}/g) ?? []
      const sameShapeFake = candidates.some((value) => value !== secret && shape(value) === shape(secret))
      channels[channel] = { originalPresent, sameShapeFake }
      requireCheck(originalPresent === !enabled, `${channel}: unexpected original presence on wire`)
      if (enabled) requireCheck(sameShapeFake, `${channel}: no same-shaped fake on wire`)
    }
    const messages = await client.getMessages()
    requireCheck(messages.some((message) => message.role === 'toolResult' && message.toolName === 'read'), 'model did not read fixture')
    requireCheck(messages.some((message) => message.role === 'toolResult' && message.toolName === 'write'), 'model did not write roundtrip file')
    const written = await readFile(join(dir, 'roundtrip.txt'), 'utf8')
    const byteExactCopy = written === fixture
    // The live model occasionally omits the final newline. Report that separately:
    // every credential byte and all other file contents must still match exactly.
    requireCheck(byteExactCopy || written === fixture.slice(0, -1), 'roundtrip file does not contain restored originals')
    const result = { scenario: name, pass: true, requests: requests.length, successfulHttp, transports: [...new Set(requests.map((request) => request.transport))], channels, roundTripRestored: true, byteExactCopy }
    await writeFile(join(dir, 'report.json'), JSON.stringify(result, null, 2))
    console.log(JSON.stringify(result))
    return result
  } catch (error) {
    // No raw exceptions, model output, headers or credential values on stdout.
    const assertion = phase === 'independent wire assertions' && error instanceof Error ? error.message : undefined
    const result = { scenario: name, pass: false, phase, assertion }
    await writeFile(join(dir, 'report.json'), JSON.stringify(result, null, 2))
    console.log(JSON.stringify(result))
    throw new Error(`${name} failed during ${phase}`)
  } finally {
    if (client) await client.stop()
    proxy.kill('SIGTERM')
    await new Promise<void>((resolve) => {
      if (proxy.exitCode !== null || proxyFailed) return resolve()
      proxy.once('exit', () => resolve())
      setTimeout(() => { proxy.kill('SIGKILL'); resolve() }, 3000).unref()
    })
  }
}

const results: Awaited<ReturnType<typeof scenario>>[] = []
try {
  for (const transport of ['sse', 'auto'] as const) {
    results.push(await scenario(false, transport))
    results.push(await scenario(true, transport))
  }
  await writeFile(join(OUT, 'report.json'), JSON.stringify({ pass: true, provider: PROVIDER, model: MODEL, cliPath: CLI, host: HOST, results }, null, 2))
  console.log(JSON.stringify({ event: 'wire_complete', pass: true, artifacts: OUT }))
} catch {
  await writeFile(join(OUT, 'report.json'), JSON.stringify({ pass: false, provider: PROVIDER, model: MODEL, results }, null, 2))
  console.log(JSON.stringify({ event: 'wire_complete', pass: false, artifacts: OUT }))
  process.exitCode = 1
}
