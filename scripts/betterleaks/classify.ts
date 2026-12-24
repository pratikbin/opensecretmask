// One row per betterleaks rule: what it is, whether its value is a secret, where
// it belongs in osm, and what to do with it.
//
//   bun run scripts/betterleaks/classify.ts            # writes classification.json
//   bun run scripts/betterleaks/classify.ts --check    # exits 1 if the file is stale
//
// Inputs: corpus/betterleaks.json (the catalog), shapes.json (how each regex was
// built, from the Go source), policy.ts (value and family judgements), and the
// osm rules as they are RIGHT NOW. Re-run it after a port to refresh `overlap`
// and `disposition`; a ported rule moves from `port` to `already-covered`.
//
// Overlap is measured, not guessed: every Match test goes through every osm
// rule one at a time (`findingsFor`), so another rule claiming the same value
// in `scan()` cannot hide a miss (plan R5).

import { existsSync, readFileSync } from 'node:fs'

import { parseGo, requiredLiteral, type Node } from './gore'
import {
  BETTERLEAKS_DIR,
  loadCatalog,
  loadJson,
  type CatalogRule,
  type ClassRow,
  type Disposition,
  type Family,
  type Shape,
  type Value,
} from './lib'
import { GENERIC_OSM, NOT_SECRET, PATH_BOUND, SECRET_NOTES, familyBySlug } from './policy'
import { OSM_RULES, findingsFor } from './osm'
import { build } from './translate'
import type { Shape as GoShape } from './shapes'

const FILE_FAMILY: Record<string, Family> = { llm: 'llm', cloud: 'cloud', devtools: 'devtools', chat: 'chat', saas: 'saas', builtin: 'core', git: 'core' }

/** Words that name a kind of credential, not a vendor. A rule keyed only on these is generic. */
const CREDENTIAL_WORDS = new Set(['secret', 'key', 'token', 'password', 'access', 'auth', 'credential', 'api', 'client', 'private', 'bearer', 'passwd', 'pwd', 'creds', 'login'])

/** A name that is only credential words (`secret`, `(?:client)?[_.-]?token`) matches any vendor's field. */
function isCredentialName(name: string): boolean {
  const letters = name.replace(/\(\?[a-zA-Z-]*:?/g, '').replace(/\{[^}]*\}|\[[^\]]*\]|\\./g, '').replace(/[^a-zA-Z]/g, '').toLowerCase()
  const ok: boolean[] = [true]
  for (let i = 1; i <= letters.length; i++) {
    ok[i] = [...CREDENTIAL_WORDS].some((w) => i >= w.length && ok[i - w.length] && letters.slice(i - w.length, i) === w)
  }
  return letters.length > 0 && ok[letters.length]!
}

const GENERIC_IDS = /^(?:generic-|curl-|kubernetes-)/

type Head = { text: string; ci: boolean; complete: boolean; stop?: Node }

/**
 * The literal text each alternative must begin with. `(?:sk|rk)_(?:test|live)_`
 * has four heads. A head ends at the first element that is not a literal, and
 * `stop` is that element.
 */
function headsOf(seq: Node[]): Head[] {
  let acc: Head[] = [{ text: '', ci: false, complete: true }]
  for (const n of seq) {
    if (n.t === 'assert' || n.t === 'look') continue
    const open = acc.filter((h) => h.complete)
    if (open.length === 0) break
    // `(?:^|[^A-Za-z0-9])` before the value is a boundary, not part of it.
    if (n.t === 'group' && open.every((h) => h.text === '') && n.alts.every((a) => a.length === 1 && (a[0]!.t === 'assert' || a[0]!.t === 'cls'))) continue
    const done = acc.filter((h) => !h.complete)
    if (n.t === 'lit') {
      const ch = String.fromCharCode(n.c)
      acc = [...done, ...open.map((h) => ({ ...h, text: h.text + ch, ci: h.ci || (n.f.i && /[A-Za-z]/.test(ch)) }))]
    } else if (n.t === 'group' && open.length * n.alts.length <= 24) {
      const next: Head[] = []
      for (const h of open) {
        for (const alt of n.alts) {
          for (const sub of headsOf(alt)) next.push({ text: h.text + sub.text, ci: h.ci || sub.ci, complete: sub.complete, stop: sub.stop })
        }
      }
      acc = [...done, ...next]
    } else acc = [...done, ...open.map((h) => ({ ...h, complete: false, stop: n }))]
  }
  return acc
}

/** A bounded loose gap after a name: `(?:.|[\n\r]){0,32}?`, `[\s\S]{0,40}`. */
const isGap = (n: Node | undefined) =>
  n?.t === 'rep' && n.max !== Infinity && n.max >= 4 && (n.body.t === 'any' || n.body.t === 'raw' || n.body.t === 'group' || (n.body.t === 'cls' && n.body.neg && n.body.items.length <= 2))

function shapeOf(r: CatalogRule, go: GoShape): { shape: Shape; head?: string; notes: string[] } {
  const notes: string[] = []
  if (!r.regex) return { shape: r.path ? 'path-only' : 'composite-only', notes }
  if (go.builder === 'Assignment' || go.builder === 'ProviderAssignment') {
    const genericNames = go.names!.some(isCredentialName)
    // Names that are only credential words give no vendor evidence; a literal head on the body does.
    if (genericNames) {
      const hs = (() => {
        try {
          return headsOf(parseGo(go.body!)[0]!)
        } catch {
          return []
        }
      })()
      if (hs.length > 0 && hs.every((h) => h.text.length >= 4)) {
        return { shape: 'token', head: hs.some((h) => h.ci) ? undefined : hs[0]!.text, notes: ['names are credential words; the body head is the evidence, so the port drops the name context'] }
      }
    }
    if (go.builder === 'ProviderAssignment') return { shape: 'provider', notes }
    return { shape: genericNames ? 'generic' : 'assignment', notes: genericNames ? ['names are credential words, not a vendor'] : notes }
  }
  if (go.builder === 'Domain') return { shape: 'domain', notes }
  if (GENERIC_IDS.test(r.id)) return { shape: 'generic', notes }
  let hs: Head[]
  let alts: Node[][]
  try {
    alts = parseGo(r.regex)
    hs = alts.length === 1 ? headsOf(alts[0]!) : alts.flatMap((a) => headsOf(a))
  } catch {
    return { shape: 'generic', notes: ['regex not parsed by gore.ts'] }
  }
  const strong = hs.length > 0 && hs.every((h) => h.text.length >= 3)
  if (strong) {
    const ci = hs.some((h) => h.ci)
    const named = hs.every((h) => isGap(h.stop))
    if (named) return { shape: 'context', notes }
    const common = hs.map((h) => h.text).reduce((a, b) => { let k = 0; while (k < a.length && a[k] === b[k]) k++; return a.slice(0, k) })
    const nts = ci ? ['head is case-insensitive upstream'] : hs.length > 1 ? [`heads: ${hs.map((h) => h.text).join(' | ')}`] : []
    return { shape: 'token', head: ci || common.length < 3 ? undefined : common, notes: [...notes, ...nts] }
  }
  const sig = (() => {
    try {
      return requiredLiteral(alts)
    } catch {
      return ''
    }
  })()
  if (sig.length >= 2 && (go.builder === 'raw' || go.builder === 'Token') && !r.regex.startsWith('(?i)\\b(?:')) return { shape: 'token', notes: [`signature ${JSON.stringify(sig)} instead of a head`] }
  // `(?:name1|name2)` then a bounded gap, then the value: a hand-written context rule.
  if (/\(\?:[^()]*\|[^()]*\)(?:\(\?s:\.\{|\(\?:\.\|)/.test(r.regex) || /\(\?s:\.\{\d+,\d+\}\??\)/.test(r.regex)) return { shape: 'context', notes }
  if (go.builder === 'Token') return { shape: 'generic', notes: ['a bare value shape with no literal head'] }
  return { shape: 'generic', notes }
}

// ── overlap ──────────────────────────────────────────────────────────────────

type Overlap = ClassRow['overlap']

function overlapOf(r: CatalogRule): Overlap {
  const tests = r.tests.filter((t) => !t.component && !t.attributes?.path)
  const matches = tests.filter((t) => t.kind === 'match')
  const rules = new Set<string>()
  const specific = new Set<string>()
  // An osm rule that carries this rule's `source` is its owner; a rule that merely finds the same value (Stripe Key on a Clerk key) is not.
  const owners = new Set(OSM_RULES.filter((o) => o.rule.source === `betterleaks:${r.id}`).map((o) => o.rule.name))
  const byTest: Record<string, string[]> = {}
  const caught = new Set<string>()
  for (const t of matches) {
    for (const { rule } of OSM_RULES) {
      // An expected value under 8 characters is an accident of nested captures upstream: osm's whole match containing it is the same find.
      const accidental = t.secret.length < 8
      if (!findingsFor(rule, t.input).some((f) => f.value === t.secret || (accidental && f.value.includes(t.secret)))) continue
      rules.add(rule.name)
      ;(byTest[t.name] ??= []).push(rule.name)
      if (!GENERIC_OSM.has(rule.name) && (owners.size === 0 || owners.has(rule.name))) {
        specific.add(rule.name)
        caught.add(t.name)
      }
    }
  }
  let nomatchHits = 0
  for (const t of tests.filter((x) => x.kind === 'nomatch')) {
    if (OSM_RULES.some(({ rule }) => specific.has(rule.name) && findingsFor(rule, t.input).length > 0)) nomatchHits++
  }
  return { rules: [...rules].sort(), specific: [...specific].sort(), caught: caught.size, total: matches.length, nomatchHits, byTest }
}

// ── one row ──────────────────────────────────────────────────────────────────

/** Whether an osm rule is the same vendor's: its name holds the rule id's vendor word (`anthropic`, `github`). */
function sameVendor(id: string, osmName: string): boolean {
  const flat = osmName.toLowerCase().replace(/[^a-z0-9]/g, '')
  const parts = id.replace(/\.\d+$/, '').split('-')
  return flat.includes(parts[0]!) || flat.includes(parts.slice(0, 2).join(''))
}

export function classifyRule(r: CatalogRule, go: GoShape): ClassRow {
  let { shape, head, notes } = shapeOf(r, go)
  if (shape === 'generic' && r.components.length > 0) shape = 'composite-only'
  const nonSecret = NOT_SECRET[r.id]
  const value: Value = nonSecret?.[0] ?? (r.id === 'pkcs12-file' ? 'other' : 'secret')
  const overlap = overlapOf(r)

  let family = familyBySlug(r.id)
  const sameVendorRules = overlap.specific.filter((n) => sameVendor(r.id, n))
  const owner = OSM_RULES.find((o) => o.rule.source === `betterleaks:${r.id}`) ?? OSM_RULES.find((o) => sameVendorRules.includes(o.rule.name))
  if (owner) family = FILE_FAMILY[owner.file]
  if (!family) throw new Error(`no family for ${r.id}: add its vendor to policy.ts`)

  const row: ClassRow = { id: r.id, shape, builder: go.builder, value, family, disposition: 'port', overlap }
  if (nonSecret) row.reason = nonSecret[1]
  else if (SECRET_NOTES[r.id]) row.reason = SECRET_NOTES[r.id]
  if (head) row.head = head
  if (go.names) row.names = go.names
  if (go.fields?.length) row.fields = go.fields
  if (go.aliases?.length) row.aliases = go.aliases
  if (go.domains) row.domains = go.domains
  if (go.params) row.params = go.params
  if (go.body !== undefined) row.body = go.body
  if (r.tests.some((t) => t.kind === 'match' && !t.component && t.secret.length < 8)) {
    notes.push('upstream expects a capture shorter than 8 characters (an accident of nested groups); port the whole match and list the tests in divergences.json')
  }
  if (r.skipReport) notes.push('skipReport upstream: reporting policy only, not a verdict on the value')

  // A generic rule is covered only by its own vendor's rule: a coincidence with another vendor's token is not coverage.
  const covered = (shape === 'generic' ? sameVendorRules : overlap.specific).length > 0
  const full = covered && overlap.caught === overlap.total && overlap.nomatchHits === 0
  const drop = (why: string) => {
    row.disposition = 'drop'
    row.dropReason = why
  }
  if (shape === 'path-only') drop('path-only: matches a file name, there is no value to mask')
  else if (value !== 'secret') {
    drop(`${value}: ${nonSecret?.[1] ?? 'not a credential'}`)
    if (covered) notes.push(`osm already masks it (${overlap.specific.join(', ')}); not a reason to keep it`)
  } else if (PATH_BOUND[r.id]) drop(`path-bound: ${PATH_BOUND[r.id]}`)
  else if (shape === 'composite-only') drop('composite-only evidence: upstream reports it only beside its companion')
  else if (covered) row.disposition = full ? 'already-covered' : 'fix-existing'
  else if (shape === 'generic') {
    const by = overlap.rules.length > 0 ? `; ${overlap.rules.join(', ')} already catches ${Object.keys(overlap.byTest).length} of ${overlap.total} Match tests` : ''
    drop(`generic: no vendor evidence; osm Secret Field and the entropy layer own bare context${by}`)
  }
  else row.disposition = 'port'

  // A rule that survives must translate: say so now, not in the porter's terminal.
  if (row.disposition === 'port' || row.disposition === 'fix-existing') {
    try {
      build(row)
    } catch (e) {
      notes.push(`translate refuses it: ${(e as Error).message.slice(0, 140)}`)
    }
  }
  if (r.components.length > 0 && shape !== 'composite-only') notes.push(`composite upstream (needs ${r.components.map((c) => c.id).join(', ')} in range); ported standalone`)
  if (notes.length > 0) row.notes = notes
  return row
}

export function classifyAll(): ClassRow[] {
  const shapes = new Map(loadJson<GoShape[]>('shapes.json').map((s) => [s.id, s]))
  return loadCatalog().map((r) => classifyRule(r, shapes.get(r.id)!))
}

const FAMILIES: Family[] = ['llm', 'cloud', 'devtools', 'chat', 'saas', 'core']
const DISPOSITIONS: Disposition[] = ['port', 'fix-existing', 'already-covered', 'drop']

export function summary(rows: ClassRow[]): string {
  const cell = (f: Family, d: Disposition) => rows.filter((r) => r.family === f && r.disposition === d).length
  const lines = [`${'family'.padEnd(10)}${DISPOSITIONS.map((d) => d.padStart(16)).join('')}${'total'.padStart(8)}`]
  for (const f of FAMILIES) {
    const counts = DISPOSITIONS.map((d) => cell(f, d))
    lines.push(`${f.padEnd(10)}${counts.map((c) => String(c).padStart(16)).join('')}${String(counts.reduce((a, b) => a + b, 0)).padStart(8)}`)
  }
  const totals = DISPOSITIONS.map((d) => rows.filter((r) => r.disposition === d).length)
  lines.push(`${'total'.padEnd(10)}${totals.map((c) => String(c).padStart(16)).join('')}${String(rows.length).padStart(8)}`)
  const byShape = new Map<string, number>()
  for (const r of rows) byShape.set(r.shape, (byShape.get(r.shape) ?? 0) + 1)
  lines.push('', `shapes: ${[...byShape].map(([k, v]) => `${k} ${v}`).join(', ')}`)
  const byValue = new Map<string, number>()
  for (const r of rows) byValue.set(r.value, (byValue.get(r.value) ?? 0) + 1)
  lines.push(`values: ${[...byValue].map(([k, v]) => `${k} ${v}`).join(', ')}`)
  return lines.join('\n')
}

if (import.meta.main) {
  const rows = classifyAll()
  const text = JSON.stringify(rows, null, 1) + '\n'
  const path = `${BETTERLEAKS_DIR}classification.json`
  if (process.argv.includes('--check')) {
    const same = existsSync(path) && readFileSync(path, 'utf8') === text
    console.log(same ? 'classification.json is current' : 'classification.json is stale: run classify.ts')
    process.exit(same ? 0 : 1)
  }
  await Bun.write(path, text)
  console.log(summary(rows))
}
