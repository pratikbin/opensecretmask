const QUANTIFIER = new Set(['?', '*', '+', '{'])
const META = new Set(['[', '(', ')', '{', '}', '?', '*', '+', '|', '^', '$', '.'])

/**
 * The fixed text a pattern must begin with.
 *
 * Two jobs: a cheap `includes` gate before running a rule, and the number of
 * leading characters a garble copies verbatim so a fake still reads as that
 * vendor's credential. `sk-ant-[a-zA-Z0-9\-_]{10,}` yields `sk-ant-`, so the
 * fake keeps the prefix and only `api03…` changes.
 */
export function literalPrefix(source: string): string {
  let out = ''
  // A leading word boundary or lookbehind consumes nothing; the literal still
  // gates the rule and must survive in the fake (for example, Tailscale's tskey-api-).
  for (let i = bodyStart(source); i < source.length; i++) {
    const c = source[i]!
    if (c === '\\') {
      const escaped = source[i + 1]
      // \d \w \s \b are classes, not literals.
      if (escaped === undefined || /[a-zA-Z0-9]/.test(escaped)) break
      if (QUANTIFIER.has(source[i + 2] ?? '')) break
      out += escaped
      i++
      continue
    }
    if (META.has(c)) break
    // A quantifier makes the character it follows optional or repeated, so
    // that character is not part of a fixed prefix.
    if (QUANTIFIER.has(source[i + 1] ?? '')) break
    out += c
  }
  return out
}

/** At most 8 characters, so a kept class never reveals more than 3 bits of a random body. */
const MAX_CLASS = 8

const ch = (t: string) => (t.length > 1 ? t[1]! : t)
const isShorthand = (t: string) => t.length > 1 && /[a-zA-Z0-9]/.test(t[1]!)

function isSmallClass(body: string): boolean {
  if (body.startsWith('^')) return false
  const tok = body.match(/\\.|[^\\]/g) ?? []
  const chars = new Set<string>()
  for (let k = 0; k < tok.length; k++) {
    const range = tok[k + 1] === '-' && k + 2 < tok.length
    const hi = tok[range ? k + 2 : k]!
    if (isShorthand(tok[k]!) || isShorthand(hi)) return false
    for (let x = ch(tok[k]!).charCodeAt(0); x <= ch(hi).charCodeAt(0) && chars.size <= MAX_CLASS; x++) {
      chars.add(String.fromCharCode(x))
    }
    if (range) k += 2
  }
  return chars.size <= MAX_CLASS
}

/** Where a pattern's own text begins: a leading \b or lookbehind consumes nothing. */
function bodyStart(source: string): number {
  if (source.startsWith('\\b')) return 2
  return /^\(\?<[!=]/.test(source) ? groupEnd(source, 0).close + 1 : 0
}

/** End of the fixed element at `i`, or -1: a literal, or an unquantified class of at most 8 characters. */
function fixedElement(s: string, i: number): number {
  let end = i + 1
  if (s[i] === '\\') {
    if (/[a-zA-Z0-9]/.test(s[i + 1] ?? '0')) return -1
    end = i + 2
  } else if (s[i] === '[') {
    const m = /^\[((?:\\.|[^\]\\])*)\]/.exec(s.slice(i))
    if (!m || !isSmallClass(m[1]!)) return -1
    end = i + m[0].length
  } else if (META.has(s[i]!)) return -1
  return QUANTIFIER.has(s[end] ?? '') ? -1 : end
}

const MODIFIER_OPEN = /^\(\?[ims]*(?:-[ims]+)?:/

/** Length of the opener at `i`: `(`, `(?:`, or a scoped modifier such as `(?i:`. */
const groupOpen = (s: string, i: number) => MODIFIER_OPEN.exec(s.slice(i, i + 12))?.[0].length ?? 1

/** End of an unquantified group whose every alternative is fixed elements, or -1. */
function fixedGroup(s: string, i: number): number {
  let j = i + groupOpen(s, i)
  if (s[j] === '?') return -1
  while (j < s.length && s[j] !== ')') {
    if (s[j] === '|') j++
    else if ((j = fixedElement(s, j)) < 0) return -1
  }
  return j < s.length && !QUANTIFIER.has(s[j + 1] ?? '') ? j + 1 : -1
}

/** The top-level alternatives of a group body. */
function alternatives(body: string): string[] {
  const parts: string[] = []
  let depth = 0
  let from = 0
  for (let j = 0; j < body.length; j++) {
    const c = body[j]
    if (c === '\\') j++
    else if (c === '[') for (j++; j < body.length && body[j] !== ']'; j += body[j] === '\\' ? 2 : 1);
    else if (c === '(') depth++
    else if (c === ')') depth--
    else if (c === '|' && depth === 0) {
      parts.push(body.slice(from, j))
      from = j + 1
    }
  }
  return [...parts, body.slice(from)]
}

/** The `)` that closes the group opened at `i` (-1 if none), and whether a `|` sits at its top level. */
function groupEnd(s: string, i: number): { close: number; alt: boolean } {
  let depth = 0
  let alt = false
  for (let j = i; j < s.length; j++) {
    const c = s[j]
    if (c === '\\') j++
    else if (c === '[') for (j++; j < s.length && s[j] !== ']'; j += s[j] === '\\' ? 2 : 1);
    else if (c === '(') depth++
    else if (c === ')' && --depth === 0) return { close: j, alt }
    else if (c === '|' && depth === 1) alt = true
  }
  return { close: -1, alt }
}

/**
 * The whole fixed head of a pattern, as regex source: every leading part the
 * pattern pins to a literal or a small choice, up to the first quantified or
 * open-ended element. `gh[pousr]_[A-Za-z0-9_]{36,}` yields `gh[pousr]_`, and
 * `(AKIA|ASIA)[A-Z0-9]{16}` yields the group, so a fake keeps the vendor and
 * the kind of key (`ghp_`, not `ghl_`) while the body stays random.
 *
 * A group that is not fixed is entered when it has one alternative and is not
 * optional, because its first pass still begins the value: the JWT pattern
 * `(ey[a-zA-Z0-9_=-]{10,}\.){2}` begins with `ey`. A leading word boundary or
 * lookbehind consumes nothing and is skipped.
 *
 * A scoped modifier group (`(?i:vendor_)`, `(?-i:…)`) is read like `(?:`, and
 * its modifier stays in the head, so the head regex keeps matching the text in
 * the case it was found. A group with several alternatives that is not fixed
 * all the way through ends the head with the alternation of their own heads:
 * `\$(?:2[abxy]|argon2(?:id|i|d)|pbkdf2[\w-]{0,12})\$` yields
 * `\$(?:2[abxy]|argon2(?:id|i|d)|pbkdf2)`, so a bcrypt fake keeps its `2b`.
 */
export function fixedHead(source: string): string {
  let i = bodyStart(source)
  let head = ''
  while (i < source.length) {
    const end = source[i] === '(' ? fixedGroup(source, i) : fixedElement(source, i)
    if (end >= 0) {
      head += source.slice(i, end)
      i = end
      continue
    }
    if (source[i] !== '(') break
    const { close, alt } = groupEnd(source, i)
    const open = groupOpen(source, i)
    if (close < 0 || source[i + open] === '?' || /^(?:[?*]|\{0)/.test(source.slice(close + 1, close + 3))) break
    const opener = source.slice(i, i + open)
    if (!alt && (opener === '(' || opener === '(?:')) {
      i += open
      continue
    }
    // The group is not fixed all the way through, so the head ends inside it:
    // what is left is each alternative's own head, any of which may be all there is.
    const heads = alternatives(source.slice(i + open, close)).map(fixedHead)
    const known = heads.filter(Boolean)
    if (known.length === 0) break
    const wrapper = opener === '(' ? '(?:' : opener
    return `${head}${wrapper}${[...known, ...(known.length < heads.length ? [''] : [])].join('|')})`
  }
  return head
}

/** The source text inside the n-th capture group (1-based) of `source`, or null when there is none. */
export function captureSource(source: string, n: number): string | null {
  let count = 0
  for (let i = 0; i < source.length; i++) {
    const c = source[i]
    if (c === '\\') i++
    else if (c === '[') for (i++; i < source.length && source[i] !== ']'; i += source[i] === '\\' ? 2 : 1);
    else if (c === '(') {
      const named = /^\(\?<[^=!]/.test(source.slice(i, i + 4))
      if (source[i + 1] === '?' && !named) continue
      if (++count < n) continue
      const { close } = groupEnd(source, i)
      if (close < 0) return null
      return source.slice(named ? source.indexOf('>', i) + 1 : i + 1, close)
    }
  }
  return null
}

/**
 * The fixed head of a capture group's own pattern. The wrapper makes a
 * top-level `|` inside the capture read as the alternation it is, and not as
 * the end of the head.
 */
export function captureHead(source: string, n: number): string | null {
  const inner = captureSource(source, n)
  return inner === null ? null : fixedHead(`(?:${inner.slice(bodyStart(inner))})`)
}
