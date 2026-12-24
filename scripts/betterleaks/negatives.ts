// Text that holds no credential, for the false-positive gate (plan R9).
//
// A rule ported from a scanner is judged on what it does to ordinary text, not
// only on its own fixtures: osm's source, a lockfile, package docs and commit
// messages are full of hashes, ids and `token` words that a context rule must
// leave alone. Items are named by `from`, never printed as text.
//
// Left out on purpose: `corpus/` (fixtures, credential-shaped by design) and
// this directory (it holds the same fixtures).

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

import { REPO_ROOT, loadCatalog, loadJson } from './lib'

export type Negative = { from: string; text: string }
export type Allow = { rule: string; from: string; reason: string }

const TEXT = /\.(?:ts|tsx|js|mjs|md|json|sh|py|toml|ya?ml|txt|lock|go)$|bun\.lock$/
const MAX_FILE = 400_000
const NODE_MODULES_FILES = 400
const NODE_MODULES_FILE_MAX = 200_000

const git = (args: string[]) => {
  const out = Bun.spawnSync(['git', ...args], { cwd: REPO_ROOT })
  if (!out.success) throw new Error(`git ${args.join(' ')} failed`)
  return out.stdout.toString()
}

function sourceTree(): Negative[] {
  const files = git(['ls-files', '-co', '--exclude-standard'])
    .split('\n')
    .filter((p) => p && TEXT.test(p) && !p.startsWith('corpus/') && !p.startsWith('scripts/betterleaks/') && !p.startsWith('node_modules/'))
  const out: Negative[] = []
  for (const p of files) {
    try {
      if (statSync(join(REPO_ROOT, p)).size > MAX_FILE) continue
      out.push({ from: `tree:${p}`, text: readFileSync(join(REPO_ROOT, p), 'utf8') })
    } catch {
      // a file deleted in the working tree
    }
  }
  return out
}

function nodeModulesSample(): Negative[] {
  const found: string[] = []
  const walk = (dir: string, depth: number) => {
    if (depth > 6) return
    let names: string[]
    try {
      names = readdirSync(dir).sort()
    } catch {
      return
    }
    for (const name of names) {
      const p = join(dir, name)
      let st: ReturnType<typeof statSync>
      try {
        st = statSync(p)
      } catch {
        continue
      }
      if (st.isDirectory()) walk(p, depth + 1)
      else if (/\.(?:md|json)$/.test(name) && st.size <= NODE_MODULES_FILE_MAX) found.push(p)
    }
  }
  walk(join(REPO_ROOT, 'node_modules'), 0)
  // Every k-th file, so the sample spans packages and is the same on every run.
  const step = Math.max(1, Math.floor(found.length / NODE_MODULES_FILES))
  return found
    .filter((_, k) => k % step === 0)
    .slice(0, NODE_MODULES_FILES)
    .map((p) => ({ from: `nm:${p.slice(REPO_ROOT.length)}`, text: readFileSync(p, 'utf8') }))
}

function gitLog(): Negative[] {
  const text = git(['log', '-n', '2000', '--format=%H%n%s%n%b'])
  return [{ from: 'gitlog:2000', text }]
}

/** Every NoMatch input of every betterleaks rule: strings upstream wrote down as "looks like it, is not". */
function upstreamNoMatches(): Negative[] {
  return loadCatalog().flatMap((r) =>
    r.tests.filter((t) => t.kind === 'nomatch' && !t.component).map((t) => ({ from: `nomatch:${r.id}::${t.name}`, text: t.input })),
  )
}

const ORDINARY_WORDS = ['International', 'Markets', 'Customer', 'Gateway', 'Production', 'Analytics', 'Dashboard', 'Reporting']
const joined = (sep: string, capital: boolean, len: number) => {
  let s = ''
  for (let k = 0; s.length < len; k++) s += (k ? sep : '') + (capital ? ORDINARY_WORDS[k % 8]! : ORDINARY_WORDS[k % 8]!.toLowerCase())
  return s.slice(0, len)
}
const ORDINARY_VALUES: Record<string, (len: number) => string> = {
  camel: (len) => joined('', true, len),
  snake: (len) => joined('_', false, len),
  kebab: (len) => joined('-', false, len),
  words: (len) => joined('', false, len),
  url: (len) => ('https://example.com/docs/guide/' + 'a'.repeat(len)).slice(0, len),
  version: (len) => ('v1.2.3-beta.4+build.5678.' + '1.'.repeat(len)).slice(0, len),
  path: (len) => ('/usr/local/lib/node_modules/' + 'pkg/'.repeat(len)).slice(0, len),
}

/** A keyword that names a vendor and nothing else: `key`, `token` or `secret` in it is already evidence of a credential. */
export const isVendorWord = (keyword: string) => !/key|token|secret|pass|auth|cred|\bpat\b/i.test(keyword)

/**
 * `vendor = value` over plain words, a URL, a version and a path, at every body length
 * from 8 to 100: a vendor name beside a value of no particular shape is not a credential.
 * `const finnhub = "InternationalMarkets"` was masked until the bare form needed a digit and a letter.
 */
export function ordinaryAssignments(keyword: string): Negative[] {
  const out: Negative[] = [{ from: `ordinary:${keyword}:fixed`, text: `const ${keyword} = "InternationalMarkets"\n` }]
  for (const [kind, make] of Object.entries(ORDINARY_VALUES)) {
    for (let len = 8; len <= 100; len++) {
      const value = make(len)
      out.push({ from: `ordinary:${keyword}:${kind}:${len}`, text: `const ${keyword} = "${value}"\n` }, { from: `ordinary:${keyword}:${kind}:${len}:bare`, text: `${keyword}: ${value}\n` })
    }
  }
  return out
}

let built: Negative[] | undefined
/** Built once: check.ts asks three times, and each build reads git and the tree. */
export function buildNegatives(): Negative[] {
  return (built ??= [...sourceTree(), ...nodeModulesSample(), ...gitLog(), ...upstreamNoMatches()])
}

export const loadAllow = () => loadJson<Allow[]>('negatives-allow.json')

/** An allow entry's `from` matches exactly, or as a prefix when it ends in `*`. */
export const isAllowed = (allow: Allow[], rule: string, from: string) =>
  allow.some((a) => a.rule === rule && (a.from === from || (a.from.endsWith('*') && from.startsWith(a.from.slice(0, -1)))))

if (import.meta.main) {
  const all = buildNegatives()
  const by = new Map<string, { n: number; bytes: number }>()
  for (const n of all) {
    const k = n.from.split(':')[0]!
    const e = by.get(k) ?? { n: 0, bytes: 0 }
    e.n++
    e.bytes += n.text.length
    by.set(k, e)
  }
  for (const [k, v] of by) console.log(`${k.padEnd(8)} ${String(v.n).padStart(6)} items ${(v.bytes / 1e6).toFixed(2)} MB`)
}
