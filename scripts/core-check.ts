// Checks for the detection core a large rule catalog relies on: keyword and
// entropy gates, fixed heads, and fakes that still match their rule. Moved out
// of unit-check.ts to stay under 1100 lines; it shares unit-check's `ok`.
import { Vault } from "../hooks/vault"
import { garble } from "../hooks/vault/garble"
import { fixedHead, captureHead } from "../hooks/detect/prefix"
import { scan, RULES, SIGNATURES, findingsFor, literalPrefixLen } from "../hooks/detect"
import { reachOf } from "../hooks/detect/span"

const R = new URL("../hooks", import.meta.url).pathname

export async function checkCore(ok: (name: string, condition: boolean) => void) {
  // KW / MH / FIT: the rule core a large catalog relies on. Synthetic rules go
  // into RULES just long enough for a second copy of the detector to load them,
  // then come out again, so the shipped rule set is untouched.
  const { rule } = await import(`${R}/detect/rule.ts`)
  const { patternFixtures } = await import("./pattern-fixtures")
  const { RULES: registry } = await import(`${R}/detect/rules/index.ts`)
  const kw = rule("KW", "high", /\bqqq[a-z0-9]{13}\b/g, 0, { keywords: ["zzvendor", "zzv"], source: "test:kw" })
  const ci = rule("CI", "high", /(?i:zzci_)[a-z0-9]{20}/g)
  const cap = rule("CAP", "high", /secret\s*=\s*(?i:(zzcap-)[a-z0-9]{20})/g, 1)
  const dot = rule("DOT", "high", /(?:zzdot|zzdash)-[a-z0-9]{20}/g)
  registry.push(kw, ci, cap, dot)
  const fresh = await import(`${R}/detect/index.ts?extra`)
  registry.length -= 4
  const body = "qqqabcdefghij123"

  ok("KW rule() keeps its 4-argument form", !("keywords" in rule("x", "low", /x/g, 0)) && rule("x", "low", /x/g, 0).group === 0)
  ok("KW rule() carries source", kw.source === "test:kw")
  ok("KW a rule without its keyword is not run", fresh.findingsFor(kw, body).length === 0)
  ok("KW the keyword is matched case-insensitively", fresh.findingsFor(kw, `ZZVendor ${body}`).length === 1)
  ok("KW the global gate skips a rule whose keyword is absent", fresh.scan(body).length === 0 && fresh.scanUngated(body).length === 1)
  ok("KW the global gate agrees: present", fresh.scan(`ZZVendor ${body}`).some((f: any) => f.rule === "KW"))
  ok("KW a shorter keyword is found inside a longer one", fresh.scan(`zzvendor ${body}`).some((f: any) => f.rule === "KW"))
  const texts = [
    ...patternFixtures().map((c: any) => c.text),
    ...(await Bun.file(`${R}/../corpus/corpus.json`).json()).positives.slice(0, 300).map((p: any) => p.value),
    `ZZV ${body}`,
  ]
  const same = (t: string) =>
    JSON.stringify(fresh.scan(t).map((f: any) => f.value + f.rule)) === JSON.stringify(fresh.scanUngated(t).map((f: any) => f.value + f.rule))
  ok(`KW gated and ungated scans agree on ${texts.length} texts`, texts.every(same))

  const dense = rule("ME", "high", /\b[a-z]{12}\b/g, 0, { minEntropy: 3 })
  ok("ME a low-entropy value is dropped", findingsFor(dense, "aaaaaaaaaaaa").length === 0)
  ok("ME a high-entropy value is kept", findingsFor(dense, "abcdefghijkl").length === 1)
  const dense1 = rule("ME1", "high", /key=([a-z0-9]{12})/g, 1, { minEntropy: 3 })
  ok("ME a capture is judged after trimming", findingsFor(dense1, "key=aaaaaaaaaaaa").length === 0 && findingsFor(dense1, "key=abcdefgh1234").length === 1)

  ok("MH a scoped modifier group is part of the head", fixedHead("(?i:zzci_)[a-z0-9]{20}") === "(?i:zzci_)")
  ok("MH a scoped modifier keeps its inner head", fixedHead("(?i:zzci_[a-z]{3})x") === "(?i:zzci_)")
  ok("MH a switched-off modifier stays in the head", fixedHead("(?-i:AB)cd[a-z]+") === "(?-i:AB)cd")
  ok("MH alternatives of a non-fixed group end the head", fixedHead("\\$(?:2[abxy]|pbkdf2[\\w-]{0,12})\\$x{20}") === "\\$(?:2[abxy]|pbkdf2)")
  ok("MH an optional modifier group gives no head", fixedHead("(?i:zzci_)?x") === "")
  ok("MH a capture's head is its own pattern's", captureHead("secret\\s*=\\s*(zzcap-[a-z]{4})", 1) === "zzcap-")
  ok("MH a capture with top-level alternatives has none", captureHead("x(zz[a-z]+|yy[a-z]+)", 1) === "(?:zz|yy)")
  ok("MH there is no capture 2", captureHead("x(a)", 2) === null)
  const ciValue = "ZzCi_" + "abcdefghij123456" + "abcd"
  ok("MH the fake keeps the case the head was found in", fresh.literalPrefixLen(ciValue) === 5 && garble(ciValue, 5).startsWith("ZzCi_"))
  const capValue = "zzcap-" + "abcdefghij123456" + "abcd"
  ok("MH a capture rule gives its secret a head", fresh.literalPrefixLen(capValue) === 6)
  const dotValue = "zzdash-" + "abcdefghij123456" + "abcd"
  ok("MH an alternation head is kept for the alternative found", fresh.literalPrefixLen(dotValue) === 7)

  const seg = (n: number) => "eyJ" + Array.from({ length: n }, (_, i) => "abcdefghijklmnopqrstuvwxyz0123456789"[(i * 7) % 36]).join("")
  const jwt = `${seg(20)}.${seg(30)}.${"s".repeat(30)}`
  const jwtFake = garble(jwt, fresh.literalPrefixLen(jwt), SIGNATURES)
  ok("MH a JWT fake opens every segment that opened eyJ", jwtFake.split(".").slice(0, 2).every((p: string) => p.startsWith("eyJ")))

  // FIT every fixture's fake is found again by the rule that found the value.
  let refits = 0
  const misses: string[] = []
  for (const c of patternFixtures()) {
    const rules = RULES.filter((r: any) => r.name === c.rule)
    if (!rules.some((r: any) => findingsFor(r, c.text).some((f: any) => f.value === c.value))) misses.push(`${c.name}: value`)
    for (let t = 0; t < 10; t++) {
      const fake = garble(c.value, literalPrefixLen(c.value), SIGNATURES)
      refits++
      if (!rules.some((r: any) => findingsFor(r, c.text.replace(c.value, fake)).some((f: any) => f.value === fake))) {
        misses.push(`${c.name}: fake`)
        break
      }
    }
  }
  ok(`FIT findingsFor finds each pattern fixture and ${refits} of its fakes (${misses.join(", ")})`, misses.length === 0)

  // The same for whole-value rules over what the upstream corpus makes them find.
  const upstream = (await Bun.file(`${R}/../corpus/corpus.json`).json()).positives as { value: string }[]
  const wholeMisses = new Set<string>()
  let wholeTried = 0
  for (const p of upstream) {
    for (const f of scan(p.value)) {
      const owner = RULES.find((r: any) => r.name === f.rule && r.group === 0)
      if (!owner || !findingsFor(owner, f.value).some((g: any) => g.value === f.value)) continue
      const fake = garble(f.value, literalPrefixLen(f.value), SIGNATURES)
      wholeTried++
      if (!findingsFor({ ...owner, accept: undefined }, fake).some((g: any) => g.value === fake)) wholeMisses.add(f.rule)
    }
  }
  ok(`FIT ${wholeTried} corpus fakes match their whole-value rule (${[...wholeMisses].join(", ")})`, wholeMisses.size === 0)

  // The alphabets a plain fake would leave: base32, hex tails, a literal suffix.
  const age = "AGE-SECRET-KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".repeat(2).slice(0, 58)
  const ageFake = new Vault().maskOf(age)
  ok("FIT a Crockford-alphabet key stays in its alphabet", /^AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}$/.test(ageFake) && ageFake !== age)
  const google = "123456789012-" + "abcdefghijklmnopqrstuvwxyz012345" + ".apps.googleusercontent.com"
  ok("FIT a literal suffix survives", new Vault().maskOf(google).endsWith(".apps.googleusercontent.com"))
  // DENY a UUID is refused where the capture takes whatever follows, and kept where the body is closed.
  const { denialOf } = await import(`${R}/detect/suppress.ts`)
  const uuid = "12345678-1234-4234-8234-123456789abc"
  const field = RULES.find((r: any) => r.name === "Secret Field")
  ok("DENY a bare UUID under a secret name is still refused", findingsFor(field, `password = ${uuid}`).length === 0)
  ok("DENY the wildcard rules refuse a UUID", ["Secret Field", "Environment Variable Secret", "Connection String Password"].every((n) => denialOf(uuid, n)?.name === "UUID"))
  ok("DENY a closed-body capture rule does not refuse a UUID", denialOf(uuid, "GitLab Session Cookie") === undefined)
  ok("DENY a placeholder is refused by a closed-body rule too", denialOf("${KEY}", "GitLab Session Cookie")?.name === "Variable reference")
  ok("DENY an unknown rule name keeps every denial", denialOf(uuid, "No Such Rule")?.name === "UUID")

  // PERF a keyword, a long gap and then the separator must not scale with the square of the gap.
  const gap = (n: number) => {
    const text = "password" + " ".repeat(n) + "="
    const t0 = performance.now()
    findingsFor(field, text)
    return performance.now() - t0
  }
  gap(1 << 12)
  ok("PERF Secret Field scans a 64 KB gap in linear time", gap(1 << 16) < 50)

  // SPAN how far a match reaches, which decides how much text around a keyword a keyword rule reads.
  const reach = (source: string, flags = "g") => JSON.stringify(reachOf(source, flags))
  ok("SPAN a literal and a bounded class", reach("foo[a-z]{2,5}") === '{"len":8,"back":0,"fwd":0}')
  ok("SPAN lookarounds and a word edge are context, not length", reach(String.raw`(?<![A-Za-z0-9])foo(?![\w-])\b`) === '{"len":3,"back":1,"fwd":1}')
  ok("SPAN a nested lookbehind adds up", JSON.parse(reach(String.raw`(?<=(?<![a-z])(?:[a-z]{1,12}[_.]){0,2})foo`)).back === 27)
  ok("SPAN a backreference is its group", JSON.parse(reach(String.raw`(?!([a-z])\1{47})x`)).fwd === 48)
  ok("SPAN an open quantifier has no reach", reach("a+") === "null" && reach("a{3,}") === "null" && reach("(?:ab)*") === "null")
  ok("SPAN an anchor needs the m flag", reach("^a") === "null" && reach("^a$", "gm") === '{"len":1,"back":1,"fwd":1}')
  ok("SPAN a unicode flag is not modelled", reach("a", "gu") === "null")
  ok("SPAN a group count multiplies", JSON.parse(reach("(?:ab|c){0,3}")).len === 6)

  // SLICE a keyword rule reads slices of the text; the same value must come out of any surroundings, even when lowercasing changes the length.
  const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  const apollo = Array.from({ length: 22 }, (_, i) => alnum[(i * 7 + 3) % 62]).join("")
  const sliceRule = RULES.find((r: any) => r.name === "Apollo API Key")
  for (const [label, before, after] of [["alone", "", ""], ["in prose", "word ".repeat(4000), "\n" + "word ".repeat(4000)], ["after a wide letter", "İ".repeat(40) + "\n", ""], ["at the very end", "x".repeat(70000) + "\n", ""]] as const) {
    const found = scan(`${before}APOLLO_API_KEY=${apollo}${after}`).find((f: any) => f.value === apollo)
    ok(`SLICE a keyword rule finds its value ${label}`, found?.rule === sliceRule?.name)
  }
  ok("SLICE a word glued to the key's name is not a key", !scan(`xAPOLLO_API_KEY=${apollo}`).some((f: any) => f.value === apollo && f.rule === sliceRule?.name))

  // REF source code writes `NAME=${VAR}\n` in one string: the reference is not a secret, a value after it is.
  const ref = "PASSWORD=" + "${secrets.env}" + "\\n"
  ok("REF a template reference before a literal newline is left alone", scan(ref).length === 0)
  ok("REF a bare value after the reference is still masked", scan(ref + apollo).length === 1)
  ok("REF a real value after the reference is still masked", scan(ref + "API_TOKEN=" + apollo).some((f: any) => f.value.startsWith(apollo)))

  // END punctuation after a key ends it; a list of allowed followers missed the rest.
  for (const [name, key] of [["Figma Personal Access Token", "figd_" + apollo + apollo.slice(0, 18)], ["Wakatime Prefixed API Key", "waka_" + (apollo + apollo).toLowerCase()]] as const) {
    ok(`END ${name} before punctuation`, [",", ".", "]", "}", "<", ":", " "].every((e) => scan(key + e + " x").some((f: any) => f.value === key)))
  }

  // TWICE a result is masked on its way out and again as the stored row; the second pass must leave it restorable.
  const twice = new Vault()
  const dsn = "BUNDLE_ENTERPRISE__CONTRIBSYS__COM=" + "ab12cd34:ef56ab78 https://" + apollo + ":" + apollo.toLowerCase() + "@enterprise.contribsys.com postgres://u:" + apollo + "@h/db"
  const once = twice.mask(dsn, "a")
  ok("TWICE a second pass changes nothing", once !== dsn && twice.mask(once, "b") === once)
  const beside = new Vault()
  const known = beside.mask(apollo + "Zz9", "a") === apollo + "Zz9" ? beside.maskOf(apollo + "Zz9") : beside.mask(apollo + "Zz9", "a")
  const tail = "Qw7Er5Ty3Ui1Op9As"
  const spanned = "API_" + "TOKEN=" + known + tail
  ok("TWICE a real tail beside a fake is masked", !beside.mask(spanned, "b").includes(tail))
  ok("TWICE and restores", beside.unmask(beside.mask(spanned, "b")).endsWith(tail))
  const mid = new Vault()
  const edge = "zzzzzzz " + "hf_" + "AbCdEfGhIjKlMn"
  mid.adopt(edge, "original-value-123456")
  ok("TWICE a match that starts inside a fake keeps no real tail", !mid.mask(edge + "OpQrStUvWxYzAbCdEfGh end", "c").includes("OpQrStUvWxYz"))
  const both = new Vault()
  both.adopt(edge, "original-value-123456")
  const crossed = "hf_" + "AbCdEfGhIjKlMn" + "OpQrStUvWxYzAbCdEfGh"
  ok("TWICE the same key alone and across a fake is masked in both places", !both.mask(edge + "OpQrStUvWxYzAbCdEfGh and " + crossed + " end", "d").includes("OpQrStUvWxYz"))
  ok("TWICE the original comes back", twice.unmask(twice.mask(once, "b")) === dsn)
}
