// Go (RE2) betterleaks rules → osm JavaScript rules. Called from a script that
// EMITS TypeScript lines; nobody pastes a regex by hand.
//
//   import { normalize, assignmentRule, providerRule, domainRule, emit } from './translate'
//
// Self-check (compiles every emitted rule, runs the hand-written cases):
//
//   bun run scripts/betterleaks/translate.ts
//
// Three decisions the tests below pin down:
//
// 1. One secret capture (plan R1). Betterleaks reports `valueGroup`, else the
//    first non-empty capture, else the whole match. Every other group becomes
//    non-capturing. Captures in different alternatives cannot be reduced to
//    one and throw.
// 2. The terminator is a lookahead built from the body's own alphabet (plan
//    R4). Go ends a token with a CONSUMING `(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`.
//    JS ends it with `(?![\w+/=-])` for a base64 body and `(?![\w-])` for the
//    rest, so a base64 body never stops before `/`, `+` or `=`, and a sentence
//    ending dot or a closing bracket after a token still ends it.
// 3. A provider rule is compact and single line. It matches a qualified name
//    (`PROD_DEEPGRAM_API_KEY=`), a call (`DeepgramClient(api_key="…")`) and an
//    object (`deepgram: { apiKey: "…" }`), and only a credential field may
//    follow the provider: `deepgram_commit=<hex>` is not a deepgram key.

import { existsSync } from 'node:fs'

import { exclusive, groups, minLen, parseGo, printAlts, requiredLiteral, type Node } from './gore'
import { ASSIGN_QUOTES, IDENT_TAIL, OPERATOR, SECRET_PADDING, SECRET_TERMINATOR, buildDomain, buildToken, namePattern, quoteMeta, type Shape as GoShape } from './shapes'
import { BETTERLEAKS_DIR, loadCatalog, loadJson, type CatalogRule, type ClassRow } from './lib'
import { findingsFor, type Rule } from './osm'

type Group = Extract<Node, { t: 'group' }>

export type Normalized = {
  source: string
  /** 0 when the whole match is the secret, 1 when one capture holds it. */
  group: 0 | 1
  /** The case-sensitive literal the match must begin with, which the prefix gate keys on. */
  head: string
  /** The leading literal exists but is case-insensitive, so no gate can use it. */
  headIgnoreCase: boolean
  notes: string[]
}

export type NormalizeOpts = {
  /** Betterleaks `valueGroup`: the capture to report. */
  valueGroup?: number
  /** Name of the capture to report; for generators that add their own capture. */
  secretName?: string
  /** Print this many leading letters case-sensitively although the pattern is insensitive. */
  pinHead?: string
  /** Report the whole match whatever the captures hold (jwt-base64: upstream's capture is a 12-character header marker). */
  wholeMatch?: boolean
  /** Accept lookarounds. Only generators that build JS-flavoured text set it. */
  extended?: boolean
}

const CANON_TERMINATOR = printAlts(parseGo(`(?:${SECRET_TERMINATOR})`), false)
const NESTED_TERMINATOR = String.raw`(?=(?i:\\?['"\x60]|[\s;)]|\\[nr]|$))`
const raw = (s: string): Node => ({ t: 'raw', s, f: { i: false, m: false, s: false } })

/** Whether a body accepts `+` or `/`: a base64-style body, whose end must not fall before `/`, `+` or `=`. */
function base64Like(alts: Node[][]): boolean {
  const visit = (n: Node): boolean => {
    if (n.t === 'lit') return n.c === 0x2b || n.c === 0x2f
    if (n.t === 'cls' && !n.neg) return n.items.some((it) => !('esc' in it) && ((it.lo <= 0x2b && it.hi >= 0x2b) || (it.lo <= 0x2f && it.hi >= 0x2f)))
    if (n.t === 'rep') return visit(n.body)
    if (n.t === 'group') return n.alts.some((s) => s.some(visit))
    return false
  }
  return alts.some((s) => s.some(visit))
}

/**
 * A negative lookahead that ends a body where its own alphabet ends. A `.` or
 * `]` after a token is punctuation and still ends it; a character the body
 * itself accepts does not.
 */
function endBoundary(body: Node[][]): Node {
  return raw(base64Like(body) ? '(?![\\w+/=-])' : '(?![\\w-])')
}

const asClass = (n: Node) => (n.t === 'cls' ? n : undefined)

/** `(?:^|[^X])` before the secret → `(?<![X])`; `(?:^|[X])` → `(?<![^X])`. */
function leadingBoundary(n: Node): Node | undefined {
  if (n.t !== 'group' || n.kind !== 'non' || n.alts.length !== 2) return undefined
  const [a, b] = n.alts
  const start = a!.length === 1 && a![0]!.t === 'assert' && (a![0] as { k: string }).k === 'bot'
  const cls = b!.length === 1 ? asClass(b![0]!) : undefined
  if (!start || !cls) return undefined
  const body = printAlts([[{ ...cls, neg: false }]], false)
  return raw(cls.neg ? `(?<!${body})` : `(?<![^${body.slice(1)})`)
}

/** `(?:[^X]|$)` after the secret → `(?![X])`. */
function negatedTerminator(n: Node): Node | undefined {
  if (n.t !== 'group' || n.kind !== 'non') return undefined
  let cls: Extract<Node, { t: 'cls' }> | undefined
  for (const alt of n.alts) {
    if (alt.length !== 1) return undefined
    const only = alt[0]!
    if (only.t === 'assert' && (only.k === 'eot' || only.k === 'eol')) continue
    const c = asClass(only)
    if (!c || !c.neg || cls) return undefined
    cls = c
  }
  return cls ? raw(`(?!${printAlts([[{ ...cls, neg: false }]], false)})`) : undefined
}

/** `(?:.|[\n\r])` is any character; written that way it overlaps on `\r` and reads as nested backtracking. */
function anyChar(alts: Node[][]): boolean {
  if (alts.length !== 2) return false
  const text = alts.map((s) => printAlts([s], false)).sort().join('|')
  return text === '[\\n\\r]|[^\\n]'
}

function rewrite(alts: Node[][]): void {
  for (const seq of alts) {
    seq.forEach((n, k) => {
      if (n.t === 'rep' && n.body.t === 'group' && n.body.kind === 'non' && anyChar(n.body.alts)) {
        seq[k] = { ...n, body: raw('[\\s\\S]') }
      } else if (n.t === 'group') rewrite(n.alts)
      else if (n.t === 'rep' && n.body.t === 'group') rewrite(n.body.alts)
    })
  }
}

function isZeroWidth(n: Node): boolean {
  return n.t === 'assert' || n.t === 'look' || (n.t === 'raw' && n.s.startsWith('(?'))
}

function chooseCapture(alts: Node[][], opts: NormalizeOpts): Group | undefined {
  const caps = groups(alts).filter((g) => g.kind === 'cap')
  if (opts.secretName) {
    const named = caps.find((g) => g.name === opts.secretName)
    if (!named) throw new Error(`no capture named ${opts.secretName}`)
    return named
  }
  if (opts.valueGroup) {
    const chosen = caps.find((g) => g.idx === opts.valueGroup)
    if (!chosen) throw new Error(`valueGroup ${opts.valueGroup} does not exist`)
    return chosen
  }
  if (caps.length === 0) return undefined
  if (caps.length === 1) return caps[0]
  const first = caps[0]!
  if (caps.every((c) => c === first || exclusive(alts, first, c))) {
    throw new Error(`unsupported regex construct: ${caps.length} captures in different alternatives; split the rule`)
  }
  if (minLen(first) === 0) throw new Error('unsupported regex construct: the first capture can be empty, so "first non-empty" is dynamic')
  return first
}

function risky(alts: Node[][], notes: string[]): void {
  const unbounded = (n: Node): boolean =>
    (n.t === 'rep' && n.max === Infinity) ||
    (n.t === 'rep' && unbounded(n.body)) ||
    ((n.t === 'group' || n.t === 'look') && n.alts.some((s) => s.some(unbounded)))
  const visit = (n: Node) => {
    if (n.t === 'rep') {
      if (n.max === Infinity && n.body.t === 'group' && n.body.alts.some((s) => s.some(unbounded))) {
        notes.push('nested unbounded repetition: check redos.ts before shipping')
      }
      visit(n.body)
    } else if (n.t === 'group' || n.t === 'look') n.alts.forEach((s) => s.forEach(visit))
  }
  alts.forEach((s) => s.forEach(visit))
}

/**
 * Go regex → `{ source, flags, group, head, … }`. Throws on anything it does
 * not translate. `flags` never holds `g`; the caller adds it.
 */
export function normalize(go: string, opts: NormalizeOpts = {}): Normalized {
  const alts = parseGo(go, opts.extended)
  const notes: string[] = []
  const cap = opts.wholeMatch ? undefined : chooseCapture(alts, opts)
  for (const g of groups(alts)) if (g.kind === 'cap' && g !== cap) g.kind = 'non'
  rewrite(alts)
  // `(?i:…)` around the whole pattern is flags, not structure: each node already carries them.
  for (let g = alts[0]?.[0]; alts.length === 1 && alts[0]!.length === 1 && g?.t === 'group' && g.kind === 'non' && g.alts.length === 1; g = alts[0]?.[0]) {
    alts[0] = g.alts[0]!
  }

  const top = alts.length === 1 ? alts[0]! : undefined
  if (top) {
    const first = top[0]
    const lead = first && leadingBoundary(first)
    if (lead) top[0] = lead
    // Whatever follows the secret is context, never part of it: lookahead, not consumption.
    const at = cap ? top.indexOf(cap) : -1
    const last = top[top.length - 1]
    if (at >= 0 && last && last !== cap) {
      const printed = printAlts([[last]], false)
      if (printed === CANON_TERMINATOR) top[top.length - 1] = endBoundary(cap!.alts)
      else {
        const negated = negatedTerminator(last)
        if (negated) top[top.length - 1] = negated
        else if (last.t === 'group' && !isZeroWidth(last)) top[top.length - 1] = raw(`(?=${printAlts([[last]], false)})`)
      }
    } else if (!cap && last && printAlts([[last]], false) === CANON_TERMINATOR) {
      top[top.length - 1] = endBoundary(top.slice(0, -1).map((x) => [x]))
    }
    // A capture that is the whole match, minus zero-width edges, is just the match.
    if (cap && cap.alts.length === 1 && top.every((n) => n === cap || isZeroWidth(n))) {
      top.splice(top.indexOf(cap), 1, ...cap.alts[0]!)
      cap.kind = 'non'
      Object.assign(cap, { idx: 0 })
    }
  }

  if (opts.pinHead) pin(top ?? alts[0]!, opts.pinHead)

  const all = alts.length === 1 ? alts[0]! : []
  // A mid-pattern `(?i)` nests the terminator in its group, out of reach of the
  // edge handling above: left as a list, it misses a key before a comma or a dot.
  const source = printAlts(alts, false).replace(NESTED_TERMINATOR, () => (base64Like(alts) ? String.raw`(?![\w+/=-])` : String.raw`(?![\w-])`))
  new RegExp(source, 'g')

  const sequence = all.filter((n) => !isZeroWidth(n))
  const headNodes: Node[] = []
  for (const n of sequence) {
    if (n.t !== 'lit') break
    headNodes.push(n)
  }
  const head = headNodes.map((n) => String.fromCharCode((n as { c: number }).c)).join('')
  const headIgnoreCase = headNodes.some((n) => n.f.i && /[A-Za-z]/.test(String.fromCharCode((n as { c: number }).c)))
  risky(alts, notes)
  const captured = groups(alts).some((g) => g.kind === 'cap')
  return { source, group: captured ? 1 : 0, head: headIgnoreCase ? '' : head, headIgnoreCase, notes }
}

/** Marks the first letters of `head` case-sensitive. */
function pin(seq: Node[], head: string): void {
  const lits = seq.filter((n) => !isZeroWidth(n))
  for (let k = 0; k < head.length; k++) {
    const n = lits[k]
    if (!n || n.t !== 'lit' || String.fromCharCode(n.c).toLowerCase() !== head[k]!.toLowerCase()) {
      throw new Error(`pinHead ${JSON.stringify(head)} is not the start of the pattern`)
    }
    n.f = { ...n.f, i: false }
    n.c = head[k]!.charCodeAt(0)
  }
}

// ── the three generators ─────────────────────────────────────────────────────

export type Generated = { re: RegExp; group: number; keywords: string[]; notes: string[] }

/**
 * A vendor name beside a plain value is no evidence: `finnhub = "InternationalMarkets"` passed on entropy alone.
 * Where no credential word or fixed head backs the match, the value must hold a digit and a letter.
 */
const LOOKS_RANDOM = String.raw`(?=[^\s"'\x60,;]{0,256}?\d)(?=[^\s"'\x60,;]{0,256}?[A-Za-z])`

/** Lowercase literals one of which every match of `names` contains. */
export function keywordsOfNames(names: string[]): string[] {
  const out = new Set<string>()
  const visit = (alts: Node[][]): boolean => {
    for (const seq of alts) {
      const lit = requiredLiteral([seq])
      if (lit) {
        out.add(lit)
        continue
      }
      const wide = seq.find((n) => n.t === 'group' && n.alts.length > 1 && n.kind === 'non')
      if (!wide || !visit((wide as Group).alts)) return false
    }
    return true
  }
  for (const name of names) {
    if (!visit(parseGo(name))) throw new Error(`no literal every match of ${JSON.stringify(name)} must contain`)
  }
  return [...out].sort()
}

/**
 * What may follow a provider name before `=`: qualifier words, then a word that
 * names a credential. `deepgram_commit` ends in neither, so it is refused;
 * `voyageai_api_key`, `circleci_project_secret` and `airtable_oauth_token` pass.
 */
const QUALIFIERS = String.raw`(?:ai|api|app|application|access|auth|oauth2?|client|cloud|personal|project|private|secret|consumer|user|service|account|admin|master|root|license|bot|session|bearer|sdk|ingest|rest|live|prod|production|dev|server|org|organization|team|workspace|public)`
const CREDENTIAL_WORDS = String.raw`(?:key|token|secret|password|passwd|pwd|credentials?|auth(?:orization)?|pat|apikey)`
const DEFAULT_FIELDS = String.raw`(?:${QUALIFIERS}[ _.-]?){0,4}${CREDENTIAL_WORDS}`

const toGenerated = (n: Normalized, keywords: string[]): Generated => ({ re: new RegExp(n.source, 'g'), group: n.group, keywords, notes: n.notes })

const finish = (goText: string, extra: NormalizeOpts, keywords: string[]) => toGenerated(normalize(goText, { ...extra, extended: true }), keywords)

/** The body as Go text wrapped in the one capture the generators report. */
const secretCapture = (body: string) => `(?P<secret>${body})`
const TERMINATOR = `(?:${SECRET_TERMINATOR})`

/** `NAMES … = "BODY"`: betterleaks `Assignment`, one line, bounded. */
export function assignmentRule(names: string[], body: string): Generated {
  // A double-underscore env var name (BUNDLE_ENTERPRISE__CONTRIBSYS__COM) is evidence on its own.
  const evidence = names.every((n) => n.includes('__')) ? '' : LOOKS_RANDOM
  const go =
    `(?i:(?:${names.join('|')})${IDENT_TAIL}${ASSIGN_QUOTES})${OPERATOR}${SECRET_PADDING}${evidence}` +
    secretCapture(body) +
    TERMINATOR
  return finish(go, { secretName: 'secret' }, keywordsOfNames(names))
}

/**
 * `PROVIDER … credential field … = "BODY"`: the one-line subset of betterleaks
 * `ProviderAssignment`. `fields` are `WithFields` words ("api key"); empty means
 * the default credential fields. `aliases` are assignment-only names ("CO_API_KEY").
 */
export function providerRule(names: string[], fields: string[], aliases: string[], body: string): Generated {
  const provider = `(?:${names.join('|')})`
  const field = fields.length > 0 ? fields.map(namePattern).join('|') : DEFAULT_FIELDS
  const eq = String.raw`["'\x60]?[ \t]{0,5}(?:=>|:=|=|:)[ \t]{0,5}["'\x60]?`
  const start = String.raw`(?<![A-Za-z0-9])`
  // A lookbehind, so the engine jumps to the provider name instead of trying a
  // qualifier at every position: 5.8 ms → 0.1 ms per rule on 1 MB.
  const qualified = String.raw`(?<=(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,12}[_.-]){0,2})`
  const direct = `${qualified}${provider}(?:[ _.-]?(?:${field})${eq}|${eq}${LOOKS_RANDOM})`
  const alias = aliases.length > 0 ? `|${qualified}(?:${aliases.map(namePattern).join('|')})${eq}` : ''
  const call = `${start}${provider}[\\w.]{0,30}\\([^()}\\n]{0,100}?(?<![\\w.-])(?:${field})${eq}`
  const object = `${start}${provider}["'\\x60]?[ \\t]{0,3}[:=]>?[ \\t]{0,3}[{\\[(][^()}\\n]{0,100}?(?<![\\w.-])(?:${field})${eq}`
  const go = `(?i:${direct}${alias}|${call}|${object})${secretCapture(body)}${TERMINATOR}`
  return finish(go, { secretName: 'secret' }, keywordsOfNames(names))
}

/** `https://HOST/…?param=BODY`: betterleaks `Domain`. */
export function domainRule(domains: string[], params: string[], body: string, within = 100): Generated {
  return finish(buildDomain(domains, params, body, within), {}, domains.map((d) => d.toLowerCase()))
}

// ── emit ─────────────────────────────────────────────────────────────────────

export type FilterInfo =
  | { kind: 'none' }
  /** `entropy(secret) < N`, plus any further skip clauses upstream joins with `||`. */
  | { kind: 'entropy'; op: '<' | '<='; value: number; rest: string[] }
  | { kind: 'complex'; text: string }

/** Splits on `||` outside quotes, backticks and brackets. */
function splitOr(cel: string): string[] {
  const out: string[] = []
  let depth = 0
  let quote = ''
  let cur = ''
  for (let i = 0; i < cel.length; i++) {
    const c = cel[i]!
    if (quote) {
      cur += c
      if (c === '\\' && quote !== '`') cur += cel[++i] ?? ''
      else if (c === quote) quote = ''
    } else if (c === '"' || c === "'" || c === '`') {
      quote = c
      cur += c
    } else if ('([{'.includes(c)) {
      depth++
      cur += c
    } else if (')]}'.includes(c)) {
      depth--
      cur += c
    } else if (c === '|' && cel[i + 1] === '|' && depth === 0) {
      out.push(cur.trim())
      cur = ''
      i++
    } else cur += c
  }
  out.push(cur.trim())
  return out
}

export function parseFilter(cel: string): FilterInfo {
  const text = cel.trim()
  if (!text) return { kind: 'none' }
  if (/\blet\b|&&|^\/\//.test(text)) return { kind: 'complex', text: text.replace(/\s+/g, ' ').slice(0, 300) }
  const clauses = splitOr(text)
  const at = clauses.findIndex((c) => /^entropy\(finding\["secret"\]\)\s*(<=|<)\s*[0-9.]+$/.test(c))
  if (at < 0) return { kind: 'complex', text: text.replace(/\s+/g, ' ').slice(0, 300) }
  const m = clauses[at]!.match(/(<=|<)\s*([0-9.]+)$/)!
  const rest = clauses.filter((_, k) => k !== at).map((c) => c.replace(/\s+/g, ' ').slice(0, 160))
  return { kind: 'entropy', op: m[1] as '<' | '<=', value: Number(m[2]), rest }
}

const ACRONYMS = new Set(['ad', 'sas', 'api', 'ai', 'id', 'pat', 'url', 'jwt', 'sdk', 'ci', 'cd', 'sts', 'ssh', 'tf', 'scim', 'cdn', 'ibm', 'aws', 'gcp', 'sql', 'ui', 'ip', 'dsn', 'eu', 'us', 'ca', 'cli', 'hmac'])
const SPECIAL: Record<string, string> = { '1password': '1Password', onesignal: 'OneSignal', planetscale: 'PlanetScale', langsmith: 'LangSmith', openrouter: 'OpenRouter', posthog: 'PostHog', rubygems: 'RubyGems', nvidia: 'NVIDIA', deepseek: 'DeepSeek', elevenlabs: 'ElevenLabs', assemblyai: 'AssemblyAI', npm: 'npm', pypi: 'PyPI',  github: 'GitHub', gitlab: 'GitLab', openai: 'OpenAI', huggingface: 'Hugging Face', newrelic: 'New Relic', pagerduty: 'PagerDuty', hashicorp: 'HashiCorp', sendgrid: 'SendGrid', circleci: 'CircleCI', launchdarkly: 'LaunchDarkly', oauth: 'OAuth', personnal: 'Personal', workos: 'WorkOS' }

/** `deepgram-api-key.1` → `Deepgram API Key`. Porters may pass their own name. */
export function ruleName(id: string): string {
  return id
    .replace(/\.\d+$/, '')
    .split('-')
    .map((w) => SPECIAL[w] ?? (ACRONYMS.has(w) ? w.toUpperCase() : w[0]!.toUpperCase() + w.slice(1)))
    .join(' ')
}

export const severityOf = (confidence: string): Rule['severity'] =>
  confidence === 'high' ? 'critical' : confidence === 'medium' ? 'high' : 'medium'

export type Emitted = {
  /** The TypeScript source line, ready to write into a rules file. */
  line: string
  name: string
  re: RegExp
  group: number
  keywords: string[]
  minEntropy?: number
  filter: FilterInfo
  /** Set when upstream's filter is not a plain entropy floor and a documented NoMatch needs it: a human resolves it. */
  filterDisposition?: string
  notes: string[]
}

/** `wholeMatch` defaults to true when upstream's expected secret is shorter than osm's minimum secret length. */
export type EmitOpts = { name?: string; pinHead?: string; wholeMatch?: boolean }

const MIN_SECRET_LEN = 8

const shapesById = () => new Map(loadJson<GoShape[]>('shapes.json').map((s) => [s.id, s]))

/** Build the osm rule for one classified betterleaks rule. */
export function build(row: Pick<ClassRow, 'id' | 'shape'>, opts: EmitOpts = {}): Generated & { catalog: CatalogRule } {
  const catalog = loadCatalog().find((r) => r.id === row.id)
  const go = shapesById().get(row.id)
  if (!catalog || !go) throw new Error(`unknown rule ${row.id}`)
  if (row.shape === 'path-only' || row.shape === 'composite-only') throw new Error(`${row.id}: a ${row.shape} rule has no regex to emit`)
  let gen: Generated
  if ((go.builder === 'Assignment' || go.builder === 'ProviderAssignment') && row.shape === 'token') {
    // The names are only credential words, so the body's literal head is the whole evidence.
    gen = toGenerated(normalize(buildToken(go.body!), { pinHead: opts.pinHead }), [])
  } else if (go.builder === 'Assignment' && go.verified && go.prefix === '') {
    gen = assignmentRule(go.names!, go.body!)
  } else if (go.builder === 'ProviderAssignment' && go.verified && go.prefix === '') {
    gen = providerRule(go.names!, go.fields ?? [], go.aliases ?? [], go.body!)
  } else if (go.builder === 'Domain' && go.verified) {
    gen = domainRule(go.domains!, go.params!, go.body!, go.within)
  } else {
    // Upstream's capture is sometimes an accident of a nested group (the 5-character `xxxx-` inside a
    // Teams webhook URL, the 12-character header marker of a base64 JWT): osm masks the whole match.
    const accidental = catalog.tests.some((t) => t.kind === 'match' && !t.component && t.secret.length < MIN_SECRET_LEN)
    const base = { valueGroup: catalog.valueGroup || undefined, wholeMatch: opts.wholeMatch ?? accidental }
    let n = normalize(catalog.regex, { ...base, pinHead: opts.pinHead })
    // A pattern that is insensitive throughout has no case-sensitive head, so no prefix gate and no
    // fake that keeps the head. When every fixture spells the head one way, print it that way.
    const head = n.headIgnoreCase ? headOf(catalog.regex) : ''
    const spelled = head.length >= 3 && !opts.pinHead ? observedSpelling(catalog, head) : undefined
    if (spelled) {
      try {
        n = normalize(catalog.regex, { ...base, pinHead: spelled })
        n.notes.push(`head pinned to the one spelling its fixtures use: ${spelled}`)
      } catch {
        // the head sits inside a capture that stays; keep the case-insensitive form
      }
    }
    const keyword = n.headIgnoreCase ? headOf(catalog.regex) : ''
    gen = toGenerated(n, keyword.length >= 3 ? [keyword.toLowerCase()] : [])
  }
  return { ...gen, catalog }
}

/** The one way every Match fixture spells `head`, or undefined when they differ or none shows it. */
function observedSpelling(catalog: CatalogRule, head: string): string | undefined {
  const seen = new Set<string>()
  const re = new RegExp(quoteMeta(head), 'gi')
  for (const t of catalog.tests) {
    if (t.kind !== 'match' || t.component) continue
    for (const m of t.input.matchAll(re)) seen.add(m[0])
  }
  return seen.size === 1 ? [...seen][0] : undefined
}

/** The leading literal of a Go regex, case ignored, for a keyword when no case-sensitive gate exists. */
function headOf(go: string): string {
  const alts = parseGo(go)
  if (alts.length !== 1) return ''
  let out = ''
  for (const n of alts[0]!) {
    if (n.t === 'assert' || n.t === 'look') continue
    if (n.t === 'group' && n.kind === 'cap' && n.alts.length === 1) {
      for (const m of n.alts[0]!) {
        if (m.t !== 'lit') return out
        out += String.fromCharCode(m.c)
      }
      return out
    }
    if (n.t !== 'lit') return out
    out += String.fromCharCode(n.c)
  }
  return out
}

const quote = (s: string) => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`

export function emit(row: Pick<ClassRow, 'id' | 'shape'>, opts: EmitOpts = {}): Emitted {
  const built = build(row, opts)
  const { catalog } = built
  const filter = parseFilter(catalog.filter)
  const name = opts.name ?? ruleName(row.id)
  const notes = [...built.notes]
  const bare: Rule = { name, severity: severityOf(catalog.confidence), re: built.re, group: built.group }

  // A token with a literal prefix is its own evidence; an entropy floor goes in
  // only where a documented NoMatch needs it. Context rules keep upstream's floor.
  const isToken = row.shape === 'token'
  let minEntropy: number | undefined
  let filterDisposition: string | undefined
  const wanted = !isToken || nomatchHit(bare, catalog)
  if (filter.kind !== 'none' && !wanted) {
    notes.push('upstream filter not carried over: the literal head is the evidence and no NoMatch test needs it')
  } else if (filter.kind === 'entropy') {
    minEntropy = filter.value
    if (filter.op === '<=') notes.push(`upstream skips entropy <= ${filter.value}; osm skips only below minEntropy`)
    if (filter.rest.length > 0) {
      filterDisposition = `upstream also skips on: ${filter.rest.join(' || ')}. osm has no tokenRatio or matchesAny; port it as a NoMatch fixture or a deny.ts shape, or say why it is not needed`
    }
  } else if (filter.kind === 'complex') {
    filterDisposition = `complex upstream filter, resolve by hand: ${filter.text}`
  }

  // Upstream skips a text without its keyword even when the regex does not need it (OVH: `app_secret` only counts beside "ovh").
  // The generated rule then fires on that shape anywhere, so say so and let the porter pin the vendor name in.
  const unpinned = (catalog.keywords ?? []).filter((k) => built.keywords.length > 0 && !built.keywords.some((b) => b.includes(k.toLowerCase())))
  if (unpinned.length > 0 && !isToken) notes.push(`upstream gates on [${unpinned.join(', ')}], which the regex does not require: pin it into the regex or the rule fires without it`)

  const fields = [`keywords: [${built.keywords.map(quote).join(', ')}]`]
  if (minEntropy !== undefined) fields.push(`minEntropy: ${minEntropy}`)
  fields.push(`source: ${quote(`betterleaks:${row.id}`)}`)
  const literal = `/${built.re.source}/${built.re.flags}`
  const useKeywords = built.keywords.length > 0
  const options = useKeywords ? `{ ${fields.join(', ')} }` : `{ ${fields.filter((f) => !f.startsWith('keywords')).join(', ')} }`
  const line = `rule(${quote(name)}, ${quote(bare.severity)}, ${literal}, ${built.group}, ${options}),`
  return { line, name, re: built.re, group: built.group, keywords: built.keywords, minEntropy, filter, filterDisposition, notes }
}

/** Whether the rule, with no entropy floor, finds anything in one of its own NoMatch tests. */
function nomatchHit(rule: Rule, catalog: CatalogRule): boolean {
  return catalog.tests.some((t) => t.kind === 'nomatch' && !t.component && findingsFor(rule, t.input).length > 0)
}

// ── self-check ───────────────────────────────────────────────────────────────

/** Synthetic 40-hex value: the key shape of deepgram, generated here so no real credential is in the repo. */
const hex40 = () => Array.from({ length: 40 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('')

function selfCheck(): number {
  let failed = 0
  const ok = (label: string, cond: boolean) => {
    if (!cond) failed++
    console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`)
  }
  const throws = (label: string, f: () => unknown) => {
    try {
      f()
      ok(label, false)
    } catch {
      ok(label, true)
    }
  }

  const dg = providerRule(['deepgram'], [], [], '(?i)[a-f0-9]{40}')
  const find = (g: Generated, text: string) => [...text.matchAll(g.re)].map((m) => m[g.group])
  const key = hex40()
  ok('deepgram provider: keywords are the provider name', dg.keywords.join() === 'deepgram')
  ok('deepgram_commit=<40hex> does not match', find(dg, `deepgram_commit=${key}`).length === 0)
  ok('PROD_DEEPGRAM_KEY= matches', find(dg, `PROD_DEEPGRAM_KEY=${key}`)[0] === key)
  ok('PROD_DEEPGRAM_API_KEY="…" matches', find(dg, `export PROD_DEEPGRAM_API_KEY="${key}"`)[0] === key)
  ok('DeepgramClient(api_key=…) matches', find(dg, `client = DeepgramClient(api_key="${key}")`)[0] === key)
  ok('deepgram: { apiKey: … } matches', find(dg, `const c = { deepgram: { apiKey: "${key}" } }`)[0] === key)
  ok('DEEPGRAM = "…" matches', find(dg, `DEEPGRAM = "${key}"`)[0] === key)
  ok('DeepgramClient({ apiKey: … }) matches', find(dg, `DeepgramClient({ apiKey: "${key}" })`)[0] === key)
  ok('an object nested in the call matches', find(dg, `DeepgramClient({ opts: { api_key: "${key}" } })`)[0] === key)
  ok('a closed object before the field stops the search', find(dg, `DeepgramClient({ a: 1 }, api_key="${key}")`).length === 0)
  ok('MockDeepgramClient(api_key=…) does not match', find(dg, `MockDeepgramClient(api_key="${key}")`).length === 0)
  ok('DeepgramClient(other_api_key=…) does not match', find(dg, `DeepgramClient(other_api_key="${key}")`).length === 0)
  ok('a 41-hex value does not match', find(dg, `deepgram_key = ${key}a`).length === 0)

  const asg = assignmentRule(['acme'], '[A-Za-z0-9]{20}')
  ok('assignment ACME_SECRET = "…" matches', find(asg, 'ACME_SECRET = "abcdefghij0123456789"')[0] === 'abcdefghij0123456789')
  ok('assignment: 21 characters do not match', find(asg, 'acme_key = abcdefghij01234567890').length === 0)

  const dom = domainRule(['example.com'], ['key'], '[A-Za-z0-9]{20}')
  ok('domain rule matches ?key=', find(dom, 'GET https://api.example.com/v1/x?key=abcdefghij0123456789&b=1')[0] === 'abcdefghij0123456789')
  ok('domain rule refuses notexample.com', find(dom, 'https://notexample.com/x?key=abcdefghij0123456789 ').length === 0)

  const token = normalize(String.raw`\b(sk_live_[A-Za-z0-9+/]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`)
  ok('token: whole match, group 0, case-sensitive head', token.group === 0 && token.head === 'sk_live_')
  ok('base64 end boundary never stops before /', !new RegExp(token.source).test('sk_live_AAAAAAAAAAAAAAAAAAAA/'))
  ok('token still ends at a sentence dot', new RegExp(token.source).test('sk_live_AAAAAAAAAAAAAAAAAAAA.'))
  const mid = normalize(String.raw`(?i)\bfoo(?:.|[\n\r]){0,8}?(?i)bar(?-i:Baz)[a-z]{3}\z`)
  ok('mid-pattern (?i) is scoped, (?-i:) stays, \\z becomes $', !mid.source.includes('\\z') && mid.source.includes('(?-i:Baz)') && mid.source.includes('$'))
  const ci = new RegExp(`^${mid.source}`)
  ok('(?-i:Baz) is really case-sensitive', ci.test('FOO  BARBazxyz') && !ci.test('FOO  BARbazxyz'))
  ok('(?P<n> becomes (?<n>', !/\(\?P</.test(normalize(String.raw`(?P<a>x)`).source))
  ok('POSIX class expands', new RegExp(normalize(String.raw`[[:alnum:]]{3}`).source).test('a1Z'))
  throws('a backreference throws', () => normalize(String.raw`(a)\1`))
  throws('\\p{L} throws', () => normalize(String.raw`\p{L}+`))
  throws('captures in different alternatives throw', () => normalize(String.raw`(?:a(x+)|b(y+))`))
  ok('valueGroup picks the second capture', normalize(String.raw`(a)(b)`, { valueGroup: 2 }).group === 1)

  // Every rule the classification says to port must come out as a compiling regex.
  let built = 0
  const refused: string[] = []
  for (const row of existsSync(`${BETTERLEAKS_DIR}classification.json`) ? loadJson<ClassRow[]>('classification.json') : []) {
    if (row.disposition !== 'port') continue
    try {
      emit(row)
      built++
    } catch (e) {
      refused.push(`${row.id}: ${(e as Error).message.slice(0, 90)}`)
    }
  }
  console.log(`      ${built} rules to port emit a compiling regex; ${refused.length} refused`)
  for (const r of refused.slice(0, 40)) console.log(`        ${r}`)
  return failed
}

if (import.meta.main) process.exit(selfCheck() === 0 ? 0 : 1)
