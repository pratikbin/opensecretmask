// Performance gates for a rule that runs inside a synchronous hook (plan R6).
//
//   bun run scripts/betterleaks/redos.ts                  # every rule with a betterleaks `source`, then the full detector
//   bun run scripts/betterleaks/redos.ts --rule "<name>"  # one osm rule, any rule
//   bun run scripts/betterleaks/redos.ts --all-rules      # every osm rule
//   bun run scripts/betterleaks/redos.ts --full-only      # scan() timings only
//   flags: --deadline <ms> (default 2000 per rule)  --json
//
// Why a subprocess: a catastrophic regex does not return, and a hook that does
// not return is skipped by the engine, which then serves the unmasked text. So
// each rule runs in a child Bun that the parent kills at a hard deadline, and a
// kill is a FAIL named after the rule and the input that hung it.
//
// Per rule, adversarial inputs at 1, 4, 16 and 64 KB: the keyword and a
// separator repeated, a long run of body characters with no terminator, nested
// quotes, an unclosed call, a keyword-dense block of near misses. A run must
// finish, and time must grow about linearly: the 64 KB run may take at most 20x
// the 4 KB run plus a 10 ms floor, which a quadratic rule fails by an order of
// magnitude and timer noise does not.

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

import { REPO_ROOT, flag, loadCatalog, option } from './lib'

const SIZES = [1024, 4096, 16384, 65536]
const GROWTH = 20
const FLOOR_MS = 10
const FULL_TIMINGS = 3 // childFull prints one line per document

type Sample = { pattern: string; size: number; ms: number }

// ── child: time one rule ─────────────────────────────────────────────────────

/** Deterministic PRNG, so a failure repeats. */
function prng(seed: number) {
  let s = seed >>> 0
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32)
}

/** Words that must appear for the rule to start: its keywords, else its literal prefix, else common credential words. */
function seedsFor(rule: { keywords?: readonly string[]; re: RegExp }, literalPrefix: (s: string) => string): string[] {
  if (rule.keywords?.length) return [...rule.keywords]
  const prefix = literalPrefix(rule.re.source)
  return prefix.length >= 2 ? [prefix] : ['key', 'token', 'secret']
}

function adversarial(seeds: string[], size: number): { pattern: string; text: string }[] {
  const out: { pattern: string; text: string }[] = []
  const repeat = (unit: string) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size)
  for (const kw of seeds.slice(0, 2)) {
    out.push(
      { pattern: 'keyword and separator repeated', text: repeat(`${kw} = "`) },
      { pattern: 'keyword, then body characters with no end', text: `${kw} = "` + 'aA0_-'.repeat(Math.ceil(size / 5)).slice(0, size) },
      { pattern: 'keyword, then a hex run with no end', text: `${kw}_key=` + 'deadbeef0123'.repeat(Math.ceil(size / 12)).slice(0, size) },
      { pattern: 'nested quotes', text: repeat(`${kw}"'"'"'`) },
      { pattern: 'dotted label run before the keyword', text: repeat('a.') + kw + '=' },
      { pattern: 'dotted label run after the keyword', text: kw + '.' + repeat('a.') },
      { pattern: 'keyword and dotted labels repeated', text: repeat(`${kw}.a-b.c.`) },
      { pattern: 'unclosed call', text: `${kw}Client(` + 'a, '.repeat(Math.ceil(size / 3)).slice(0, size) },
      { pattern: 'long gap after the keyword', text: kw + ' '.repeat(size) + '=' },
      { pattern: 'near misses, keyword dense', text: repeat(`${kw}_api_key = ${'x'.repeat(9)}\n${kw}: a1b2\n`) },
      { pattern: 'base64 run', text: `${kw} = ` + 'Ab+/'.repeat(Math.ceil(size / 4)).slice(0, size) },
    )
  }
  return out
}

async function childRule(index: number) {
  const { OSM_RULES, findingsFor } = await import('./osm')
  const { literalPrefix } = await import('../../hooks/detect/prefix')
  const { rule } = OSM_RULES[index]!
  const seeds = seedsFor(rule as { keywords?: readonly string[]; re: RegExp }, literalPrefix)
  for (const size of SIZES) {
    for (const { pattern, text } of adversarial(seeds, size)) {
      // Announce first: if the next line never comes, the parent knows what hung.
      console.log(JSON.stringify({ start: pattern, size }))
      let best = Infinity
      for (let k = 0; k < 3; k++) {
        const a = performance.now()
        findingsFor(rule, text)
        best = Math.min(best, performance.now() - a)
      }
      console.log(JSON.stringify({ pattern, size, ms: best }))
    }
  }
}

// ── child: the whole detector ────────────────────────────────────────────────

function benchDocument(): string {
  let doc = ''
  const walk = (d: string) => {
    for (const f of readdirSync(d).sort()) {
      const p = join(d, f)
      if (/node_modules|\.git$|corpus|scripts\/betterleaks/.test(p)) continue
      const s = statSync(p)
      if (s.isDirectory()) walk(p)
      else if (/\.(ts|md|sh|json)$/.test(f)) doc += readFileSync(p, 'utf8')
    }
  }
  walk(REPO_ROOT.replace(/\/$/, ''))
  while (doc.length < 1_000_000) doc += doc
  return doc.slice(0, 1_000_000)
}

function keywordDense(): string {
  const words = [...new Set(loadCatalog().flatMap((r) => r.keywords ?? []))].sort()
  let doc = ''
  for (let k = 0; doc.length < 1_000_000; k++) {
    const w = words[k % words.length]!
    doc += `${w}_api_key = "${'ab12'.repeat(2)}"\n${w.toUpperCase()}_TOKEN=${'x1'.repeat(6)}\nconst ${w} = { apiKey: "short" }\n`
  }
  return doc.slice(0, 1_000_000)
}

function shortStrings(): string[] {
  const words = [...new Set(loadCatalog().flatMap((r) => r.keywords ?? []))].sort()
  const rand = prng(7)
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-'
  return Array.from({ length: 5000 }, () => {
    const w = words[Math.floor(rand() * words.length)]!
    const junk = Array.from({ length: 10 + Math.floor(rand() * 60) }, () => alphabet[Math.floor(rand() * alphabet.length)]).join('')
    return rand() < 0.5 ? `${w}_key=${junk}` : `${junk} ${w}`
  })
}

async function childFull() {
  const { scan, RULES } = await import('../../hooks/detect')
  const median = (f: () => void) => {
    const t: number[] = []
    for (let i = 0; i < 7; i++) {
      const a = performance.now()
      f()
      t.push(performance.now() - a)
    }
    return t.sort((x, y) => x - y)[3]!
  }
  const bench = benchDocument()
  console.log(JSON.stringify({ label: `1 MB repo document, scan() median of 7`, ms: median(() => scan(bench)), rules: RULES.length }))
  const dense = keywordDense()
  console.log(JSON.stringify({ label: `keyword-dense 1 MB, every betterleaks keyword with near-miss values`, ms: median(() => scan(dense)), rules: RULES.length }))
  const strings = shortStrings()
  console.log(JSON.stringify({ label: '5000 short strings, one scan() each, total', ms: median(() => strings.forEach((s) => scan(s))), rules: RULES.length }))
}

// ── parent ───────────────────────────────────────────────────────────────────

type Run = { lines: unknown[]; timedOut: boolean; stderr: string; exitCode: number }

async function runChild(args: string[], deadlineMs: number): Promise<Run> {
  const proc = Bun.spawn([process.execPath, import.meta.path, '--child', ...args], { stdout: 'pipe', stderr: 'pipe', cwd: REPO_ROOT })
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    proc.kill(9)
  }, deadlineMs)
  const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()])
  const exitCode = await proc.exited
  clearTimeout(timer)
  const lines = out
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l))
  return { lines, timedOut, stderr: err, exitCode }
}

export type RuleVerdict = { rule: string; ok: boolean; reason: string; worstMs: number; worstPattern: string }

export function judge(name: string, run: Run, expected: number): RuleVerdict {
  const samples = run.lines.filter((l): l is Sample => typeof (l as Sample).ms === 'number')
  const worst = samples.reduce((a, s) => (s.ms > a.ms ? s : a), { pattern: '-', size: 0, ms: 0 })
  const fail = (reason: string, worstPattern = worst.pattern): RuleVerdict => ({ rule: name, ok: false, reason, worstMs: worst.ms, worstPattern })
  if (run.timedOut) {
    const last = [...run.lines].reverse().find((l) => (l as { start?: string }).start) as { start: string; size: number } | undefined
    return fail(`killed at the deadline on "${last?.start ?? '?'}" at ${last?.size ?? '?'} bytes`)
  }
  if (run.stderr.trim()) return fail(`child failed: ${run.stderr.trim().split('\n')[0]!.slice(0, 120)}`)
  if (run.exitCode !== 0) return fail(`child exited ${run.exitCode} after ${samples.length} of ${expected} samples`)
  if (samples.length !== expected) return fail(`child returned ${samples.length} of ${expected} samples`)
  const by = new Map<string, Sample[]>()
  for (const s of samples) by.set(s.pattern, [...(by.get(s.pattern) ?? []), s])
  for (const [pattern, list] of by) {
    const t4 = list.find((s) => s.size === 4096)?.ms
    const t64 = list.find((s) => s.size === 65536)?.ms
    if (t4 === undefined || t64 === undefined) return fail(`no 4 KB or no 64 KB sample for "${pattern}"`)
    if (t64 > GROWTH * t4 + FLOOR_MS) {
      return fail(`superlinear on "${pattern}": 4 KB ${t4.toFixed(2)} ms, 64 KB ${t64.toFixed(2)} ms`, pattern)
    }
  }
  return { rule: name, ok: true, reason: '', worstMs: worst.ms, worstPattern: worst.pattern }
}

async function pool<T, R>(items: T[], limit: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = Array.from({ length: items.length })
  let next = 0
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const k = next++
        out[k] = await work(items[k]!)
      }
    }),
  )
  return out
}

async function parent() {
  const deadline = Number(option('deadline') ?? 2000)
  const json = flag('json')
  let failed = 0
  const report: Record<string, unknown> = {}

  if (!flag('full-only')) {
    const { OSM_RULES } = await import('./osm')
    const { literalPrefix } = await import('../../hooks/detect/prefix')
    const only = flag('rule') ? option('rule') : undefined
    const picks = OSM_RULES.map((o, index) => ({ ...o, index })).filter((o) =>
      only ? o.rule.name === only : flag('all-rules') || (o.rule as { source?: string }).source?.startsWith('betterleaks:'),
    )
    const expectedFor = (rule: (typeof OSM_RULES)[number]['rule']) => SIZES.length * adversarial(seedsFor(rule, literalPrefix), SIZES[0]!).length
    const verdicts = await pool(picks, 8, async (p) => judge(p.rule.name, await runChild(['rule', String(p.index)], deadline), expectedFor(p.rule)))
    report.rules = verdicts
    for (const v of verdicts) {
      if (!v.ok) failed++
      if (!json && (!v.ok || only)) console.log(`${v.ok ? 'PASS' : 'FAIL'}  ${v.rule}  worst ${v.worstMs.toFixed(2)} ms on "${v.worstPattern}"  ${v.reason}`)
    }
    if (verdicts.length === 0) {
      failed++
      console.log(flag('rule') ? `FAIL  no osm rule is named ${JSON.stringify(only ?? '')}` : 'FAIL  no rule was selected: nothing was timed')
    }
    if (!json) console.log(`${failed === 0 ? 'PASS' : 'FAIL'}  ${verdicts.length} rules timed at ${SIZES.map((s) => s / 1024).join('/')} KB, ${failed} failed (deadline ${deadline} ms each)`)
  }

  if (!flag('rules-only')) {
    const run = await runChild(['full'], 120_000)
    report.full = run.lines
    const timed = run.lines.filter((l) => typeof (l as { ms?: number }).ms === 'number').length
    if (run.timedOut || run.stderr.trim() || run.exitCode !== 0 || timed !== FULL_TIMINGS) {
      failed++
      console.log(`FAIL  full detector: ${run.timedOut ? 'killed at 120 s' : run.stderr.trim().split('\n')[0] || `exit ${run.exitCode}, ${timed} of ${FULL_TIMINGS} timings`}`)
    } else if (!json) {
      for (const l of run.lines as { label: string; ms: number; rules: number }[]) console.log(`      ${l.label}: ${l.ms.toFixed(1)} ms (${l.rules} rules)`)
    }
  }
  if (json) console.log(JSON.stringify(report, null, 1))
  return failed === 0 ? 0 : 1
}

if (import.meta.main) {
  const [mode, kind, index] = process.argv.slice(2)
  if (mode === '--child') {
    if (kind === 'rule') await childRule(Number(index))
    else await childFull()
  } else process.exit(await parent())
}
