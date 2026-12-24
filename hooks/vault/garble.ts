import { fitsRulesOf } from '../detect'

const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

// A fake is sent to the model by design, so it is public and predicting one
// buys nothing. Math.random is the right tool; a CSPRNG here would be theatre.
const pick = (set: string) => set[Math.floor(Math.random() * set.length)]!

const REFIT_TRIES = 4

// A PEM marker line is public structure, so BEGIN and END stay and only the
// key material between them changes. Only a value that opens as a private key
// gets this: the same text inside any other secret is secret characters.
const PEM_KEY = /^-----BEGIN[^\n-]{0,60}PRIVATE KEY/
const PEM_MARKER = /-----(?:BEGIN|END)[^\n-]{0,60}-----/g

/**
 * A format-preserving fake of `value`.
 *
 * The first `keepPrefix` characters are copied verbatim, each digit becomes a
 * digit, each letter a letter of the same case, and structure (`-`, `_`, `.`)
 * stays where it was. Length and shape survive, so the model reasons about the
 * fake exactly as it would the real credential.
 *
 * A body whose letters all sit in a-f or A-F is hex, and its fake
 * draws letters from that alphabet too. A `\n`, `\r` or `\t` escape is copied
 * whole: a key inside a JSON string must still parse after masking. A head that
 * opens a later dot-separated segment too is kept there: every JWT segment
 * opens `eyJ`, and a fake whose second segment did not would no longer be one.
 *
 * When a rule accepts `value` and the plain fake would fall outside what that
 * rule matches (a hex tail, Crockford base32, a literal domain suffix), each
 * position is narrowed to the characters the rule still accepts there, found by
 * trying them. The rule declares its own alphabets, so none is guessed.
 *
 * This is the whole reason the plugin exists. An opaque `[REDACTED]` tag tells
 * the model "something was here"; a same-shaped fake tells it "this is an
 * Anthropic key", which is what keeps its reasoning intact.
 */
export function garble(value: string, keepPrefix: number, keepInfix: readonly { at: number; text: string }[] = []): string {
  const plain = shape(value, keepPrefix, keepInfix, (_, set) => set)
  const fits = fitsRulesOf(value)
  if (!fits || fits(plain)) return plain

  const allowed = new Map<number, string>()
  const narrowed = (i: number, set: string) => {
    if (!allowed.has(i)) {
      const accepted = [...set].filter((r) => fits(value.slice(0, i) + r + value.slice(i + 1))).join('')
      allowed.set(i, accepted || value[i]!)
    }
    return allowed.get(i)!
  }
  // Positions are narrowed one by one, so a rule that ties two positions together
  // can still reject the result: a few draws, then the plain fake.
  for (let attempt = 0; attempt < REFIT_TRIES; attempt++) {
    const fitted = shape(value, keepPrefix, keepInfix, narrowed)
    if (fits(fitted)) return fitted
  }
  return plain
}

function shape(
  value: string,
  keepPrefix: number,
  keepInfix: readonly { at: number; text: string }[],
  alphabet: (i: number, set: string) => string,
): string {
  const keep = Math.min(Math.max(keepPrefix, 0), value.length)
  const head = value.slice(0, keep)
  let out = head
  const hex = value.length - keep >= 16 && /^[a-fA-F]+$/.test(value.slice(keep).replace(/[^a-zA-Z]/g, ''))
  const markers = PEM_KEY.test(value) ? [...value.matchAll(PEM_MARKER)] : []
  let m = 0
  for (let i = keep; i < value.length; i++) {
    const c = value[i]!
    while (m < markers.length && i >= markers[m]!.index + markers[m]![0].length) m++
    const marker = markers[m]
    if (marker && i >= marker.index) {
      out += value.slice(i, marker.index + marker[0].length)
      i = marker.index + marker[0].length - 1
    } else if (keep > 1 && value[i - 1] === '.' && value.startsWith(head, i)) {
      out += head
      i += head.length - 1
    } else if (c === '\\' && /[nrt]/.test(value[i + 1] ?? '')) out += c + value[++i]
    else if (c >= '0' && c <= '9') out += pick(alphabet(i, DIGITS))
    else if (c >= 'a' && c <= 'z') out += pick(alphabet(i, hex ? 'abcdef' : LOWER))
    else if (c >= 'A' && c <= 'Z') out += pick(alphabet(i, hex ? 'ABCDEF' : UPPER))
    else out += c
  }
  // A fake has the value's length, so a signature goes back at its offset and
  // nowhere else: the same text at another offset is just secret characters.
  for (const { at, text } of keepInfix) {
    if (at >= keep && value.startsWith(text, at)) out = out.slice(0, at) + text + out.slice(at + text.length)
  }
  return out
}
