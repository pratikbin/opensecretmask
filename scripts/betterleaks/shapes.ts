// Reads the betterleaks Go rule files and records HOW each regex was built.
//
//   bun run scripts/betterleaks/shapes.ts <path to the betterleaks clone>
//
// Writes scripts/betterleaks/shapes.json. The catalog only holds the finished
// regex; the builder call that made it (Token, Assignment, ProviderAssignment,
// Domain) is the real evidence of what a rule is, and it is only in the Go
// source. classify.ts reads shapes.json, so a porting agent never needs the
// clone.
//
// Proof, not a guess: every parsed call is rebuilt here from the same
// constants the Go builders use and compared with the catalog's regex. A rule
// whose rebuild differs is written with `verified: false` and classify.ts
// refuses to trust its names or body.

import { readdirSync, readFileSync } from 'node:fs'

import { loadCatalog } from './lib'

// ── the Go builders, mirrored from internal/rulebuilder/{regex,provider}.go ──

export const OPERATOR = String.raw`(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`
export const IDENT_TAIL = String.raw`(?:[ \t\w.-]{0,20})`
export const ASSIGN_QUOTES = String.raw`[\s'"]{0,3}`
export const SECRET_PADDING = String.raw`[\x60'"\s=]{0,5}`
export const SECRET_TERMINATOR = String.raw`\\?['"\x60]|[\s;)]|\\[nr]|$`
const SECRET_SUFFIX = `)(?:${SECRET_TERMINATOR})`
const DOMAIN_SECRET_SUFFIX = `)(?:${SECRET_TERMINATOR}|[&#\\\\%.,/<>\\]}])`

const CREDENTIAL_FIELD = String.raw`(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token`
const WRAPPER_NAME = String.raw`(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client`
const FIELD_OPERATOR = String.raw`["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?`
const SCOPE_TEXT = String.raw`(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?`
const OPTIONS_CALL = String.raw`(?:options|config(?:uration)?|settings|credentials|auth|dict)\(`
const FIELD_START = String.raw`[^\w\n"'\x60()\]}.-]`
const FIELD_OWNER = String.raw`(?:(?:self|this|config|options|opts)\.)?`
const OWNER_START = String.raw`(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b`
const OWNER_PREFIX = String.raw`(?:new|create|make|init|configure|setup|async)?_?`
const OWNER_LINE = String.raw`[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?`
const LINE_END = String.raw`[ \t]*(?:#[^\n]*)?\r?\n`
const YAML_LINE = String.raw`(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?` + LINE_END
const YAML_PARENT = String.raw`[ \t]+["']?(?:` + WRAPPER_NAME + String.raw`)["']?[ \t]*:` + LINE_END
const RECORD_KEY = String.raw`\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?`
const RECORD_GAP = String.raw`(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)`
const QUALIFIED_START = String.raw`(?:\b|_|(?:^|[\s"'\x60(])(?-i:-D))`
const QUALIFIED_END = String.raw`[ \t]{0,20}`
const SCOPE_LINES = 8
const DOMAIN_PREFIX = String.raw`(?:^|[^A-Za-z0-9-])(?i:`
const DOMAIN_GAP_PREFIX = String.raw`)(?:\?|[:/?\\][^\s"'<>#]{0,`
const DOMAIN_GAP_SUFFIX = String.raw`}(?:\?|&(?:amp;)?|\\u0026))(?:`

export const quoteMeta = (s: string) => s.replace(/[\\.+*?()|[\]{}^$]/g, '\\$&')
const cutIgnoreCase = (p: string): [string, boolean] => (p.startsWith('(?i)') ? [p.slice(4), true] : [p, false])
/** `api key` → a pattern that also takes `api_key`, `api-key` and `apikey`. */
export const namePattern = (name: string) => name.split(/\s+/).filter(Boolean).map(quoteMeta).join('[ _.-]?')
const namePatterns = (names: string[]) => names.map(namePattern)

export const buildToken = (pattern: string) => {
  const [body, ci] = cutIgnoreCase(pattern)
  return (ci ? '(?i)' : '') + String.raw`\b(` + body + SECRET_SUFFIX
}

export const buildAssignment = (names: string[], pattern: string) => {
  const [body, ci] = cutIgnoreCase(pattern)
  const ids = `(?:${names.join('|')})` + IDENT_TAIL + ASSIGN_QUOTES
  return (ci ? '(?i)' + ids : `(?i:${ids})`) + OPERATOR + SECRET_PADDING + '(' + body + SECRET_SUFFIX
}

export type ProviderOpts = { fields: string[]; aliases: string[] }

export function buildProvider(names: string[], pattern: string, opts: ProviderOpts) {
  const [body, ci] = cutIgnoreCase(pattern)
  const provider = `(?:${names.join('|')})`
  const lines = (line: string) => `(?:${line}){0,${SCOPE_LINES}}?`
  let fields = CREDENTIAL_FIELD
  let direct = provider + IDENT_TAIL
  let recordLabel = provider + String.raw`(?:[\w.-]|:\w)*`
  if (opts.fields.length > 0) {
    fields = opts.fields.join('|')
    recordLabel = provider + String.raw`[ :_.-]?(?:` + fields + ')'
    direct = QUALIFIED_START + recordLabel + QUALIFIED_END
  }
  if (opts.aliases.length > 0) {
    direct = `(?:${direct}|${QUALIFIED_START}(?:${opts.aliases.join('|')})${QUALIFIED_END})`
  }
  const fieldAssignment = String.raw`["'\x60]?(?:` + fields + ')' + FIELD_OPERATOR
  const bracket = OWNER_START + OWNER_PREFIX + provider + OWNER_LINE + String.raw`[({\[]`
  const table =
    String.raw`(?m:^)[ \t]*\[\[?[^\]\n]*?\b` + provider + String.raw`[\w-]*["']?(?:\.(?:` + WRAPPER_NAME + String.raw`))?[ \t]*\]\]?` + LINE_END
  const scopedBody =
    lines(SCOPE_TEXT + String.raw`\(?\r?\n`) + `(?:${SCOPE_TEXT}(?:${FIELD_START}|${OPTIONS_CALL}))??`
  const yaml =
    String.raw`(?m:^)[ \t]*["']?` + provider + String.raw`[\w-]*["']?[ \t]*:` + LINE_END + `(?:${YAML_PARENT})?` + lines(YAML_LINE) + String.raw`[ \t]+`
  const scoped = `(?:(?:${bracket}|${table})${scopedBody}${FIELD_OWNER}|${yaml})${fieldAssignment}`
  const record =
    RECORD_KEY + recordLabel + String.raw`["']?` + RECORD_GAP + String.raw`["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?`
  return (
    (ci ? '(?i)' : '') +
    `(?:(?i:${direct}${ASSIGN_QUOTES})${OPERATOR}${SECRET_PADDING}` +
    `|(?i:${scoped}|${record}))(` +
    body +
    SECRET_SUFFIX
  )
}

export function buildDomain(domains: string[], params: string[], pattern: string, within: number) {
  return (
    DOMAIN_PREFIX + domains.map(quoteMeta).join('|') + DOMAIN_GAP_PREFIX + within + DOMAIN_GAP_SUFFIX +
    params.map(quoteMeta).join('|') + ')=(' + pattern + DOMAIN_SECRET_SUFFIX
  )
}

// ── a small Go expression reader ─────────────────────────────────────────────

type Tok = { k: 'str' | 'id' | 'num' | 'p'; v: string }
type Node =
  | { t: 'str'; v: string }
  | { t: 'num'; v: number }
  | { t: 'id'; name: string }
  | { t: 'call'; fn: string; args: Node[] }
  | { t: 'cat'; parts: Node[] }
  | { t: 'lit'; elems: Node[] }
  | { t: 'other' }

const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', '\\': '\\', '"': '"', "'": "'" }

function unescapeGo(body: string): string {
  return body.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[ntr\\"'])/g, (_, e: string) =>
    e.length > 1 ? String.fromCharCode(parseInt(e.slice(1), 16)) : ESCAPES[e]!,
  )
}

function tokenize(src: string): Tok[] {
  const out: Tok[] = []
  let i = 0
  while (i < src.length) {
    const c = src[i]!
    if (/\s/.test(c)) i++
    else if (c === '/' && src[i + 1] === '/') i = src.indexOf('\n', i) < 0 ? src.length : src.indexOf('\n', i)
    else if (c === '/' && src[i + 1] === '*') i = src.indexOf('*/', i) + 2
    else if (c === '`') {
      const end = src.indexOf('`', i + 1)
      out.push({ k: 'str', v: src.slice(i + 1, end) })
      i = end + 1
    } else if (c === '"') {
      let j = i + 1
      while (src[j] !== '"') j += src[j] === '\\' ? 2 : 1
      out.push({ k: 'str', v: unescapeGo(src.slice(i + 1, j)) })
      i = j + 1
    } else if (c === "'") {
      let j = i + 1
      while (src[j] !== "'") j += src[j] === '\\' ? 2 : 1
      out.push({ k: 'num', v: src.slice(i, j + 1) })
      i = j + 1
    } else if (/[A-Za-z_]/.test(c)) {
      let j = i
      while (/[\w]/.test(src[j] ?? '')) j++
      out.push({ k: 'id', v: src.slice(i, j) })
      i = j
    } else if (/[0-9]/.test(c)) {
      let j = i
      while (/[\w.]/.test(src[j] ?? '')) j++
      out.push({ k: 'num', v: src.slice(i, j) })
      i = j
    } else if (c === ':' && src[i + 1] === '=') {
      out.push({ k: 'p', v: ':=' })
      i += 2
    } else {
      out.push({ k: 'p', v: c })
      i++
    }
  }
  return out
}

class Reader {
  i = 0
  constructor(readonly toks: Tok[]) {}
  peek = () => this.toks[this.i]
  is = (v: string) => this.peek()?.k === 'p' && this.peek()?.v === v
  eat(v: string) {
    if (!this.is(v)) throw new Error(`expected ${v} at token ${this.i}: ${JSON.stringify(this.peek())}`)
    this.i++
  }

  /** Skips one expression: balanced brackets up to a `,` or closer at depth 0. */
  skipExpr() {
    let depth = 0
    for (; this.i < this.toks.length; this.i++) {
      const t = this.toks[this.i]!
      if (t.k !== 'p') continue
      if ('([{'.includes(t.v)) depth++
      else if (')]}'.includes(t.v)) {
        if (depth === 0) return
        depth--
      } else if (t.v === ',' && depth === 0) return
    }
  }

  expr(): Node {
    const parts = [this.primary()]
    while (this.is('+')) {
      this.i++
      parts.push(this.primary())
    }
    return parts.length === 1 ? parts[0]! : { t: 'cat', parts }
  }

  args(close: string): Node[] {
    const out: Node[] = []
    while (!this.is(close)) {
      out.push(this.expr())
      if (this.is(',')) this.i++
    }
    this.eat(close)
    return out
  }

  primary(): Node {
    const t = this.peek()
    if (!t) throw new Error('eof')
    if (t.k === 'str') {
      this.i++
      return { t: 'str', v: t.v }
    }
    if (t.k === 'num') {
      this.i++
      return { t: 'num', v: Number(t.v) }
    }
    if (t.k === 'p' && t.v === '[') {
      // []string{...} and []config.RuleTest{...}
      while (!this.is('{')) this.i++
      this.i++
      return { t: 'lit', elems: this.args('}') }
    }
    if (t.k === 'p' && t.v === '&') {
      this.i++
      return this.primary()
    }
    if (t.k === 'id') {
      let name = t.v
      this.i++
      while (this.is('.')) {
        this.i++
        name += '.' + this.peek()!.v
        this.i++
      }
      if (this.is('(')) {
        this.i++
        return { t: 'call', fn: name, args: this.args(')') }
      }
      if (this.is('{')) {
        this.i++
        return { t: 'lit', elems: this.args('}') }
      }
      return { t: 'id', name }
    }
    const start = this.i
    this.skipExpr()
    if (this.i === start) throw new Error(`stuck at ${JSON.stringify(t)}`)
    return { t: 'other' }
  }
}

/** Evaluates string-valued Go: literals, `+`, named constants, a lone Sprintf. */
function evalStr(n: Node, vars: Map<string, Node>, seen = new Set<string>()): string | undefined {
  switch (n.t) {
    case 'str':
      return n.v
    case 'cat': {
      const parts = n.parts.map((p) => evalStr(p, vars, seen))
      return parts.every((p) => p !== undefined) ? parts.join('') : undefined
    }
    case 'id': {
      const v = vars.get(n.name)
      if (!v || seen.has(n.name)) return undefined
      return evalStr(v, vars, new Set(seen).add(n.name))
    }
    case 'call': {
      if (n.fn !== 'fmt.Sprintf') return undefined
      const [fmt, ...rest] = n.args.map((a) => evalStr(a, vars, seen))
      if (fmt === undefined || rest.some((r) => r === undefined)) return undefined
      let k = 0
      return fmt.replace(/%s/g, () => rest[k++]!)
    }
    default:
      return undefined
  }
}

const evalList = (n: Node | undefined, vars: Map<string, Node>): string[] | undefined => {
  if (n?.t === 'id') n = vars.get(n.name)
  if (!n || n.t !== 'lit') return undefined
  const out = n.elems.map((e) => evalStr(e, vars))
  return out.every((s) => s !== undefined) ? (out as string[]) : undefined
}

// ── one file → one record per rulebuilder.Add ────────────────────────────────

export type Shape = {
  id: string
  file: string
  builder: 'Token' | 'Assignment' | 'ProviderAssignment' | 'Domain' | 'raw' | 'none'
  /** Text written before the builder call, e.g. `\b`. */
  prefix?: string
  names?: string[]
  body?: string
  fields?: string[]
  aliases?: string[]
  domains?: string[]
  params?: string[]
  within?: number
  /** True when rebuilding the call reproduces the catalog regex byte for byte. */
  verified: boolean
}

function fileVars(toks: Tok[]): Map<string, Node> {
  const vars = new Map<string, Node>()
  for (let i = 1; i < toks.length; i++) {
    const t = toks[i]!
    const isDecl = t.k === 'p' && (t.v === ':=' || t.v === '=') && toks[i - 1]!.k === 'id' && toks[i - 2]?.v !== '.'
    if (!isDecl || vars.has(toks[i - 1]!.v)) continue
    const r = new Reader(toks)
    r.i = i + 1
    try {
      const n = r.expr()
      if (n.t !== 'other') vars.set(toks[i - 1]!.v, n)
    } catch {
      // not an expression we read; the name stays unresolved
    }
  }
  return vars
}

function shapeOf(id: string, file: string, regexNode: Node | undefined, vars: Map<string, Node>, catalogRegex: string): Shape {
  const base: Shape = { id, file, builder: 'none', verified: false }
  if (!regexNode) return { ...base, verified: catalogRegex === '' }
  const parts = regexNode.t === 'cat' ? regexNode.parts : [regexNode]
  const callAt = parts.findIndex((p) => p.t === 'call' && p.fn.startsWith('rulebuilder.'))
  if (callAt < 0) {
    const text = evalStr(regexNode, vars)
    return { ...base, builder: 'raw', verified: text === catalogRegex }
  }
  const call = parts[callAt] as Extract<Node, { t: 'call' }>
  const prefix = evalStr({ t: 'cat', parts: parts.slice(0, callAt) }, vars) ?? ''
  const tail = parts.slice(callAt + 1)
  if (tail.length > 0) return { ...base, builder: 'raw', verified: false }
  const fn = call.fn.replace('rulebuilder.', '')
  const [a0, a1, a2, a3] = call.args
  let built: string | undefined
  const out: Shape = { ...base, prefix }
  if (fn === 'Token' && a0) {
    const body = evalStr(a0, vars)
    if (body !== undefined) {
      out.builder = 'Token'
      out.body = body
      built = buildToken(body)
    }
  } else if (fn === 'Assignment' && a0 && a1) {
    const names = evalList(a0, vars)
    const body = evalStr(a1, vars)
    if (names && body !== undefined) {
      out.builder = 'Assignment'
      out.names = names
      out.body = body
      built = buildAssignment(names, body)
    }
  } else if (fn === 'ProviderAssignment' && a0 && a1) {
    const names = evalList(a0, vars)
    const body = evalStr(a1, vars)
    const opts: ProviderOpts = { fields: [], aliases: [] }
    const raw = { fields: [] as string[], aliases: [] as string[] }
    for (const o of call.args.slice(2)) {
      if (o.t !== 'call') continue
      const words = o.args.map((x) => evalStr(x, vars))
      if (words.some((w) => w === undefined)) continue
      if (o.fn === 'rulebuilder.WithFields') raw.fields.push(...(words as string[]))
      if (o.fn === 'rulebuilder.WithAssignmentAliases') raw.aliases.push(...(words as string[]))
    }
    opts.fields = namePatterns(raw.fields)
    opts.aliases = namePatterns(raw.aliases)
    if (names && body !== undefined) {
      out.builder = 'ProviderAssignment'
      out.names = names
      out.body = body
      out.fields = raw.fields
      out.aliases = raw.aliases
      built = buildProvider(names, body, opts)
    }
  } else if (fn === 'Domain' && a0 && a1 && a2 && a3) {
    const domains = evalList(a0, vars)
    const params = evalList(a1, vars)
    const body = evalStr(a2, vars)
    const within = a3.t === 'num' ? a3.v : undefined
    if (domains && params && body !== undefined && within !== undefined) {
      out.builder = 'Domain'
      out.domains = domains
      out.params = params
      out.body = body
      out.within = within
      built = buildDomain(domains, params, body, within)
    }
  }
  if (built === undefined) return { ...base, builder: 'raw', verified: false }
  out.verified = prefix + built === catalogRegex
  return out
}

export function parseGoFile(file: string, src: string, catalogRegex: (id: string) => string | undefined): Shape[] {
  const toks = tokenize(src)
  const vars = fileVars(toks)
  const shapes: Shape[] = []
  for (let i = 0; i + 4 < toks.length; i++) {
    if (!(toks[i]!.v === 'rulebuilder' && toks[i + 2]!.v === 'Add' && toks[i + 3]!.v === '(')) continue
    // Only the literal form `rulebuilder.Add(config.Rule{`; a helper call is left to the caller.
    if (!(toks[i + 4]!.v === 'config' && toks[i + 6]!.v === 'Rule' && toks[i + 7]!.v === '{')) continue
    const r = new Reader(toks)
    r.i = i + 8
    let id = ''
    let regex: Node | undefined
    while (!r.is('}')) {
      const key = r.peek()!.v
      r.i += 2
      if (key === 'ID' || key === 'Regex') {
        const at = r.i
        try {
          const n = r.expr()
          if (key === 'ID') id = evalStr(n, vars) ?? ''
          else regex = n
        } catch {
          r.i = at
          r.skipExpr()
        }
      } else r.skipExpr()
      if (r.is(',')) r.i++
    }
    shapes.push(shapeOf(id, file, regex, vars, catalogRegex(id) ?? ''))
  }
  return shapes
}

if (import.meta.main) {
  const clone = process.argv[2]
  if (!clone) throw new Error('usage: bun run scripts/betterleaks/shapes.ts <betterleaks clone>')
  const catalog = loadCatalog()
  const byId = new Map(catalog.map((r) => [r.id, r]))
  const shapes: Shape[] = []
  const files = readdirSync(`${clone}/rules`).filter((n) => n.endsWith('.go') && !n.endsWith('_test.go')).sort()
  for (const f of files) {
    const src = readFileSync(`${clone}/rules/${f}`, 'utf8')
    shapes.push(...parseGoFile(`rules/${f}`, src, (id) => byId.get(id)?.regex))
  }
  // Rules built by a helper function (onfido, curl, kubernetes, generic) have no
  // literal builder call to read. They keep their catalog regex and are
  // classified from its text.
  const byGo = new Set(shapes.map((s) => s.id))
  for (const r of catalog) {
    if (!byGo.has(r.id)) shapes.push({ id: r.id, file: r.file, builder: 'raw', verified: false })
  }
  const extra = shapes.filter((s) => !byId.has(s.id)).map((s) => s.id)
  if (extra.length > 0) throw new Error(`Go source names rules the catalog lacks: ${extra.join(',')}`)
  shapes.sort((a, b) => (a.id < b.id ? -1 : 1))
  await Bun.write(new URL('./shapes.json', import.meta.url), JSON.stringify(shapes, null, 1) + '\n')
  const by = new Map<string, number>()
  for (const s of shapes) by.set(`${s.builder}${s.verified ? '' : ' (unverified)'}`, (by.get(`${s.builder}${s.verified ? '' : ' (unverified)'}`) ?? 0) + 1)
  console.log(`${shapes.length} rules`, Object.fromEntries(by))
}
