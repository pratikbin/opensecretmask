// The oracle: does an osm rule do what betterleaks' own tests say it must?
//
//   bun run scripts/betterleaks/check.ts [--file llm|cloud|devtools|chat|saas|builtin|git]
//                                        [--rule "<osm rule name>"] [--json]
//                                        [--baseline] [--no-negatives]
//
// A unit is one osm rule (every rule of that name) against one betterleaks
// rule's tests. Units come from two places: osm rules carrying
// `source: 'betterleaks:<id>'`, and classification.json's `overlap` (an osm
// rule that already finds that rule's Match values). Per unit, with
// `findingsFor` evaluating the osm rule ALONE so another rule's claim in
// `scan()` cannot hide a miss (plan R5):
//
//   Match     the exact expected secret is among the findings
//   NoMatch   the rule finds nothing
//   fake      the secret's fake (Vault.maskOf) is found by the same rule in the
//             same text, differs from the secret, and Vault mask → unmask
//             returns the original text
//   negatives rules with a `source` find nothing in osm's own tree, a lockfile,
//             package docs and commit text (negatives.ts)
//
// Component tests (a companion rule's own test) and path-dependent tests are
// counted and skipped, never silently. A failure is allowed only if
// divergences.json lists it by betterleaks rule id and test name, with a reason.
// Exit 1 on any unlisted failure; `--baseline` prints the numbers and exits 0.

import { readdirSync } from 'node:fs'
import { BETTERLEAKS_DIR, flag, loadCatalog, loadJson, option, show, type CatalogRule, type CatalogTest, type ClassRow } from './lib'
import { OSM_RULES, findingsFor, scan, type Rule } from './osm'
import { scanUngated } from '../../hooks/detect'
import { buildNegatives, isAllowed, isVendorWord, loadAllow, ordinaryAssignments } from './negatives'
import { Vault } from '../../hooks/vault'

const FAKE_DRAWS = 16

type Divergence = { rule: string; test: string; reason: string }

export type Failure = { kind: 'miss' | 'wrong-value' | 'nomatch-hit' | 'fake' | 'roundtrip' | 'keyword'; test: string; detail: string }
export type UnitResult = {
  osm: string
  file: string
  betterleaks: string
  via: 'source' | 'overlap'
  match: { pass: number; total: number }
  nomatch: { pass: number; total: number }
  /** Fakes minted for passing Match tests: found again by the originating rule with its full predicate, and by its shape alone. */
  fake: { total: number; full: number; shape: number }
  skipped: { component: number; path: number }
  divergent: string[]
  failures: Failure[]
}

// One file per porting family (divergences/<family>.json) so parallel porters never share a file.
const divergences = [
  ...loadJson<Divergence[]>('divergences.json'),
  ...readdirSync(`${BETTERLEAKS_DIR}divergences`).filter((f) => f.endsWith('.json')).flatMap((f) => loadJson<Divergence[]>(`divergences/${f}`)),
]
const diverges = (rule: string, test: string) => divergences.find((d) => d.rule === rule && d.test === test)
/** The entries a failing test claimed; the rest are stale. */
const used = new Set<Divergence>()

/** A listed divergence whose test passes now is a lie in the file: the fix landed and the entry stayed. */
function staleDivergences(): Failure[] {
  return divergences.filter((d) => !used.has(d)).map((d) => ({ kind: 'miss' as const, test: `${d.rule}::${d.test}`, detail: 'stale divergence: the test passes now, remove the entry' }))
}

export type Unit = { name: string; file: string; rules: Rule[]; bl: CatalogRule; via: 'source' | 'overlap' }

/**
 * One unit per betterleaks rule: the osm rules that carry its `source`, or, while
 * nothing is ported, the osm rules that already find its Match values. Several
 * osm rules together stand for one upstream rule (Buildkite has five token
 * rules, upstream one), so the unit judges them as a union.
 */
export function unitsFor(filter: { file?: string; rule?: string }): Unit[] {
  const classification = loadJson<ClassRow[]>('classification.json')
  const units: Unit[] = []
  for (const bl of loadCatalog()) {
    const sourced = OSM_RULES.filter((o) => o.rule.source === `betterleaks:${bl.id}`)
    const row = classification.find((r) => r.id === bl.id)
    const overlap = row && (row.disposition === 'fix-existing' || row.disposition === 'already-covered') ? OSM_RULES.filter((o) => row.overlap.specific.includes(o.rule.name)) : []
    const owners = sourced.length > 0 ? sourced : overlap
    if (owners.length === 0) continue
    const names = [...new Set(owners.map((o) => o.rule.name))]
    units.push({ name: names.join(' + '), file: owners[0]!.file, rules: owners.map((o) => o.rule), bl, via: sourced.length > 0 ? 'source' : 'overlap' })
  }
  return units.filter((u) => (!filter.file || u.file === filter.file) && (!filter.rule || u.rules.some((r) => r.name === filter.rule)))
}

const findAll = (rules: Rule[], text: string) => rules.flatMap((r) => findingsFor(r, text))

export function checkUnit(u: Unit): UnitResult {
  const res: UnitResult = {
    osm: u.name,
    file: u.file,
    betterleaks: u.bl.id,
    via: u.via,
    match: { pass: 0, total: 0 },
    nomatch: { pass: 0, total: 0 },
    fake: { total: 0, full: 0, shape: 0 },
    skipped: { component: 0, path: 0 },
    divergent: [],
    failures: [],
  }
  const fail = (t: CatalogTest, kind: Failure['kind'], detail: string) => {
    const d = diverges(u.bl.id, t.name)
    if (d) {
      used.add(d)
      res.divergent.push(`${t.name}: ${d.reason}`)
    } else res.failures.push({ kind, test: t.name, detail })
  }
  for (const t of u.bl.tests) {
    if (t.component) {
      res.skipped.component++
      continue
    }
    if (t.attributes?.path) {
      res.skipped.path++
      continue
    }
    const found = findAll(u.rules, t.input)
    if (t.kind === 'nomatch') {
      res.nomatch.total++
      if (found.length === 0) res.nomatch.pass++
      else fail(t, 'nomatch-hit', `found ${found.map((f) => show(f.value)).join(', ')}`)
      continue
    }
    res.match.total++
    if (!found.some((f) => f.value === t.secret)) {
      fail(t, found.length > 0 ? 'wrong-value' : 'miss', `expected ${show(t.secret)}${found.length > 0 ? `, found ${found.map((f) => show(f.value)).join(', ')}` : ''}`)
      continue
    }
    res.match.pass++
    const owners = u.rules.filter((r) => findingsFor(r, t.input).some((f) => f.value === t.secret))
    const bad = fakeRoundTrip(owners, t, res.fake)
    if (bad) fail(t, bad.kind, bad.detail)
  }
  return res
}

/** Mint the fake the plugin would, put it back in the same text, and require the rule that found the secret to find it again, with its own entropy floor and accept test. */
function fakeRoundTrip(owners: Rule[], t: CatalogTest, tally: UnitResult['fake']): { kind: Failure['kind']; detail: string } | undefined {
  const vault = new Vault()
  const fake = vault.maskOf(t.secret)
  if (fake === t.secret) return { kind: 'fake', detail: 'the fake equals the secret' }
  if (fake.length !== t.secret.length) return { kind: 'fake', detail: `length ${t.secret.length} became ${fake.length}` }
  tally.total++
  // A fake is random, so one draw can sit under an entropy floor by chance: the rule must find at least one of several.
  const draws = [fake, ...Array.from({ length: FAKE_DRAWS - 1 }, () => new Vault().maskOf(t.secret))]
  const refinds = (rules: Rule[]) => draws.some((d) => findAll(rules, t.input.split(t.secret).join(d)).some((f) => f.value === d))
  const shape = refinds(owners.map((r) => ({ ...r, minEntropy: undefined, accept: undefined }) as Rule))
  const full = refinds(owners)
  if (shape) tally.shape++
  if (full) tally.full++
  if (!full) return { kind: 'fake', detail: shape ? `none of ${FAKE_DRAWS} fakes has the shape and passes the rule's entropy floor or accept test` : `the rule finds none of ${FAKE_DRAWS} fakes: the fake lost the shape` }
  const masked = vault.mask(t.input, 'betterleaks-check')
  if (masked.includes(t.secret)) return { kind: 'roundtrip', detail: 'Vault.mask left the secret in the text' }
  if (vault.unmask(masked) !== t.input) return { kind: 'roundtrip', detail: 'unmask did not return the original text' }
  return undefined
}

/** Betterleaks-sourced rules over text that holds no credential. */
function checkNegatives(): { checked: number; failures: { rule: string; from: string }[]; allowed: number } {
  const sourced = OSM_RULES.filter((o) => o.rule.source?.startsWith('betterleaks:'))
  const negatives = buildNegatives()
  const allow = loadAllow()
  const failures: { rule: string; from: string }[] = []
  let allowed = 0
  const judge = (rule: Rule, n: { from: string; text: string }) => {
    if (findingsFor(rule, n.text).length === 0) return
    if (isAllowed(allow, rule.name, n.from)) allowed++
    else failures.push({ rule: rule.name, from: n.from })
  }
  // A rule's own NoMatch tests are judged in the unit; here they are everyone else's negatives too.
  for (const { rule } of sourced) for (const n of negatives) judge(rule, n)
  let checked = sourced.length * negatives.length
  for (const { rule } of sourced) {
    for (const keyword of (rule.keywords ?? []).filter(isVendorWord)) {
      for (const n of ordinaryAssignments(keyword)) {
        checked++
        judge(rule, n)
      }
    }
  }
  return { checked, failures, allowed }
}

/** Every Match with a keyword rule: the found match must contain one of the rule's keywords. */
function keywordViolations(units: Unit[]): Failure[] {
  const out: Failure[] = []
  for (const u of units) {
    for (const rule of u.rules ) {
      if (!rule.keywords?.length) continue
      for (const t of u.bl.tests.filter((x) => x.kind === 'match' && !x.component)) {
        const hit = [...t.input.matchAll(rule.re)].find((m) => m[rule.group] === t.secret)
        if (hit && !rule.keywords.some((k) => hit[0].toLowerCase().includes(k))) {
          out.push({ kind: 'keyword', test: `${u.bl.id}::${t.name}`, detail: `the match holds none of [${rule.keywords.join(', ')}]` })
        }
      }
    }
  }
  return out
}

/**
 * The prefix and keyword gates only decide whether a rule is tried: with them off, the
 * detector must report exactly the same values. A keyword the regex does not require
 * (a porter's or emit()'s guess) makes a gated scan miss what an ungated one finds.
 * Run over every betterleaks input and the small text files of the tree.
 */
function gateViolations(): Failure[] {
  // A keyword rule is tried on slices around its keyword, so each input also runs inside prose, where
  // a lookaround or a boundary at the edge of a slice would read the wrong character.
  const filler = buildNegatives().find((n) => n.from === 'tree:README.md')?.text.slice(0, 3000) ?? 'plain words. '.repeat(200)
  const tests = loadCatalog().flatMap((r) => r.tests.map((t) => ({ from: `${r.id}::${t.name}`, text: t.input })))
  const inputs = [
    ...tests,
    ...tests.filter((_, k) => k % 3 === 0).map((t) => ({ from: `${t.from} in prose`, text: `${filler}\n${t.text}\n${filler}` })),
    ...tests.filter((_, k) => k % 7 === 0).map((t) => ({ from: `${t.from} glued`, text: `a${t.text}b` })),
    ...buildNegatives().filter((n) => n.from.startsWith('tree:') && n.text.length < 120_000),
  ]
  const key = (found: { rule: string; value: string }[]) => found.map((f) => `${f.rule}\0${f.value}`).sort()
  const out: Failure[] = []
  for (const { from, text } of inputs) {
    const gated = key(scan(text))
    const open = key(scanUngated(text))
    const names = (a: string[], b: string[]) => [...new Set(a.filter((k) => !b.includes(k)).map((k) => k.split('\0')[0]))].join(', ') || 'none'
    if (gated.length !== open.length || gated.some((k, i) => k !== open[i])) {
      out.push({ kind: 'keyword', test: from, detail: `a gated scan and an ungated one differ (${gated.length} vs ${open.length} findings); gate misses: ${names(open, gated)}; gate adds: ${names(gated, open)}` })
    }
  }
  return out
}

/** What osm does with every betterleaks test today, with no rule mapped to a test: any rule at all, then only a rule that owns the vendor. */
function baselineSummary(): string {
  const rows = loadJson<ClassRow[]>('classification.json')
  const tests = loadCatalog().flatMap((r) => r.tests.filter((t) => !t.component && !t.attributes?.path).map((t) => ({ r, t })))
  const matches = tests.filter((x) => x.t.kind === 'match')
  const nomatches = tests.filter((x) => x.t.kind === 'nomatch')
  const anyMatch = matches.filter(({ t }) => OSM_RULES.some(({ rule }) => findingsFor(rule, t.input).some((f) => f.value === t.secret))).length
  const anyNoMatch = nomatches.filter(({ t }) => OSM_RULES.some(({ rule }) => findingsFor(rule, t.input).length > 0)).length
  const specificMatch = rows.reduce((a, r) => a + r.overlap.caught, 0)
  const specificTotal = rows.reduce((a, r) => a + r.overlap.total, 0)
  const specificNoMatch = rows.reduce((a, r) => a + r.overlap.nomatchHits, 0)
  const secrets = rows.filter((r) => r.value === 'secret')
  const secretCaught = secrets.reduce((a, r) => a + r.overlap.caught, 0)
  const secretTotal = secrets.reduce((a, r) => a + r.overlap.total, 0)
  return [
    `baseline over ${matches.length} Match and ${nomatches.length} NoMatch tests (component and path-dependent tests skipped)`,
    `  Match with the exact value, by any osm rule:            ${anyMatch}/${matches.length}`,
    `  Match with the exact value, by an osm rule of the vendor: ${specificMatch}/${specificTotal}  (secret-valued rules only: ${secretCaught}/${secretTotal})`,
    `  NoMatch hit by any osm rule:                            ${anyNoMatch}/${nomatches.length}`,
    `  NoMatch hit by an osm rule that owns the vendor:        ${specificNoMatch}`,
  ].join('\n')
}

function main() {
  if (flag('baseline')) console.log(baselineSummary() + '\n')
  const units = unitsFor({ file: option('file'), rule: option('rule') })
  if (units.length === 0) {
    console.log(`FAIL  no unit matches ${JSON.stringify({ file: option('file'), rule: option('rule') })}: nothing was checked`)
    return 1
  }
  const results = units.map(checkUnit)
  const whole = !option('rule') && !option('file')
  const keyword = [...keywordViolations(units), ...(whole ? gateViolations() : []), ...(whole ? staleDivergences() : [])]
  const negatives = flag('no-negatives') || option('rule') ? undefined : checkNegatives()

  if (flag('json')) {
    console.log(JSON.stringify({ results, keyword, negatives }, null, 1))
  } else {
    for (const r of results) {
      const ok = r.failures.length === 0
      if (flag('baseline') && ok) continue
      console.log(
        `${ok ? 'PASS' : 'FAIL'}  ${r.osm} (${r.file}) ← ${r.betterleaks} [${r.via}]  match ${r.match.pass}/${r.match.total}  nomatch ${r.nomatch.pass}/${r.nomatch.total}` +
          `${r.divergent.length ? `  divergent ${r.divergent.length}` : ''}  skipped ${r.skipped.component}c/${r.skipped.path}p`,
      )
      if (!flag('baseline')) for (const f of r.failures.slice(0, 6)) console.log(`        ${f.kind.padEnd(11)} ${f.test}: ${f.detail}`)
    }
    for (const k of keyword) console.log(`FAIL  keyword ${k.test}: ${k.detail}`)
    if (negatives) {
      for (const f of negatives.failures.slice(0, 30)) console.log(`FAIL  negative ${f.rule} fires on ${f.from}`)
      if (negatives.failures.length > 30) console.log(`      … ${negatives.failures.length - 30} more`)
    }
  }

  const sum = (f: (r: UnitResult) => number) => results.reduce((a, r) => a + f(r), 0)
  const empty = [sum((r) => r.match.total) === 0 && 'no Match test ran', negatives?.checked === 0 && 'no negative ran'].filter(Boolean) as string[]
  for (const e of empty) console.log(`FAIL  empty suite: ${e}`)
  const failures = sum((r) => r.failures.length) + keyword.length + (negatives?.failures.length ?? 0) + empty.length
  const line = [
    `${results.length} units (${results.filter((r) => r.via === 'source').length} from source, ${results.filter((r) => r.via === 'overlap').length} from overlap)`,
    `Match ${sum((r) => r.match.pass)}/${sum((r) => r.match.total)} with the exact value`,
    `NoMatch ${sum((r) => r.nomatch.pass)}/${sum((r) => r.nomatch.total)} clean`,
    `skipped ${sum((r) => r.skipped.component)} component, ${sum((r) => r.skipped.path)} path-dependent`,
    `divergent ${sum((r) => r.divergent.length)}`,
    `fake round trip: originating rule ${sum((r) => r.fake.full)}/${sum((r) => r.fake.total)}, shape alone ${sum((r) => r.fake.shape)}/${sum((r) => r.fake.total)}`,
    negatives ? `negatives ${negatives.checked} runs, ${negatives.failures.length} hits, ${negatives.allowed} allowed` : 'negatives skipped',
    `${failures} failures`,
  ].join('; ')
  if (!flag('json')) console.log(`\n${failures === 0 ? 'PASS' : 'FAIL'}  ${line}`)
  if (flag('baseline')) {
    console.log('baseline mode is informational, not enforced: the exit code is 0 whatever the numbers say')
    return 0
  }
  return failures === 0 ? 0 : 1
}

if (import.meta.main) process.exit(main())
