# betterleaks → osm: the tooling

What is here lets an agent port a [betterleaks](https://github.com/betterleaks/betterleaks)
rule into `hooks/detect/rules/` and prove the port, instead of trusting it.
Nothing here ships in the plugin. Nothing here sends a secret anywhere.

```
corpus/betterleaks.json      509 rules, 2555 tests (pinned catalog, generated; not in git, see below)
scripts/betterleaks/
  osmdump.go.txt             the Go program that made the catalog
  shapes.ts → shapes.json    how each regex was built (Token / Assignment / ProviderAssignment), from the Go source
  policy.ts                  value and family judgements a regex cannot give (data, argue with a line)
  classify.ts → classification.json   one row per rule: shape, value, family, overlap, disposition
  gore.ts                    Go RE2 parser and JavaScript printer
  translate.ts               normalize / assignmentRule / providerRule / domainRule / emit
  check.ts                   the oracle: betterleaks' own tests against an osm rule
  redos.ts                   killable performance gates
  negatives.ts               text that holds no credential
  divergences.json           failures that are allowed, per rule id and test name
  negatives-allow.json       false positives that are allowed, per osm rule and source
  osm.ts                     rules by file; `findingsFor`
```

## The catalog

Pinned to betterleaks `dc012bc99ec90743f01e78605df02952a6040c64` (MIT, see
`THIRD-PARTY.md`). `corpus/betterleaks.json` has sha256
`a31eb1d5544f0bdca1307df28eb715b25c7fb7c847ec2e8d01589f1cca9ec727`.

The file holds thousands of upstream test keys, so GitHub push protection rejects
it and git ignores it. Rebuild it once to run the scripts here. The catalog comes from betterleaks' own rule
builder, so no model or script rewrote a regex. It ran in a CreateOS sandbox
because it needs a Go toolchain and the module cache:

```sh
git clone https://github.com/betterleaks/betterleaks && cd betterleaks
git checkout dc012bc99ec90743f01e78605df02952a6040c64
mkdir -p cmd/osmdump && cp <osm>/scripts/betterleaks/osmdump.go.txt cmd/osmdump/main.go
# base64 on stdout: `cos offload -o` truncates large or binary output files, stdout is not truncated
cos offload . 'go run ./cmd/osmdump | gzip -9 | base64 -w0' > catalog.b64
base64 -d < catalog.b64 | gunzip > <osm>/corpus/betterleaks.json
shasum -a 256 <osm>/corpus/betterleaks.json     # record it above
```

The Go call is `rulebuilder.Config()`; the dumper prints every rule's id,
description, regex, keywords, confidence, filter, `skipReport`, components, path,
`valueGroup` and tests. After a re-extract run, in order:

```sh
bun run scripts/betterleaks/shapes.ts <clone>     # shapes.json; `verified: true` means the rebuilt regex equals the catalog's
bun run scripts/betterleaks/classify.ts           # classification.json and the family × disposition table
```

## Porting a rule

```sh
# 1. what to do with it
bun -e 'console.log((await Bun.file("scripts/betterleaks/classification.json").json()).filter(r => r.family === "llm" && r.disposition === "port").map(r => r.id).join("\n"))'

# 2. emit it, from a script: nobody pastes a regex by hand
bun -e '
import { emit } from "./scripts/betterleaks/translate"
const rows = await Bun.file("scripts/betterleaks/classification.json").json()
const e = emit(rows.find(r => r.id === "deepgram-api-key"))
console.log(e.line, e.filterDisposition ?? "", e.notes)'

# 3. prove it
bun run scripts/betterleaks/check.ts --file llm            # Match, NoMatch, fake round trip, negatives
bun run scripts/betterleaks/redos.ts --rule "Deepgram API Key"
bun run scripts/betterleaks/classify.ts                    # the rule moves from `port` to `already-covered`
```

`emit(row, { name?, pinHead?, wholeMatch? })` returns
`{ line, name, re, group, keywords, minEntropy?, filter, filterDisposition?, notes }`.
`line` is `rule('Name', 'critical', /…/g, group, { keywords, minEntropy, source: 'betterleaks:<id>' }),`.

**`filterDisposition` is yours to resolve.** Betterleaks' CEL `filter` is turned
into `minEntropy` when it is a plain `entropy(secret) < N`. When it also has a
`tokenRatio` or `matchesAny` clause, or is a `let …` program, osm has no
equivalent: the line carries the entropy part, `filterDisposition` names the rest,
and you either write a NoMatch fixture that needs it, add a `deny.ts` shape (the
integration agent owns that file), or say why it is not needed. A token with a
literal head gets no filter unless one of its own NoMatch tests needs it.

## The oracle

`check.ts` judges a unit: the osm rules carrying `source: 'betterleaks:<id>'`, or,
while nothing is ported, the osm rules that already find that rule's Match values.
Each rule is evaluated alone with `findingsFor`, so another rule's claim in `scan()`
cannot hide a miss.

| test | passes when |
| --- | --- |
| Match | the exact expected secret is among the findings |
| NoMatch | the rule finds nothing |
| fake | `Vault.maskOf` gives a fake of the same length that the same rule still finds, and `mask` then `unmask` returns the input |
| negatives | no sourced rule fires in osm's tree, a lockfile, package docs, commit text or any upstream NoMatch input |
| keywords | every match of a rule with `keywords` contains one |

Component tests (a companion rule's own test) and tests that need a file path are
counted and skipped. A failure is allowed only as an entry
`{ "rule": "<betterleaks id>", "test": "<test name>", "reason": "…" }` in
`divergences.json`; a false positive in `negatives-allow.json` as
`{ "rule": "<osm rule name>", "from": "<source>", "reason": "…" }` (`from` ends in
`*` for a prefix). Never an aggregate count. `--baseline` prints today's numbers
and exits 0.

Two upstream quirks are already listed: betterleaks reports the first non-empty
capture, and for `jwt-base64` and `microsoft-teams-webhook` that capture is a
fragment (a 12-character header marker, a 5-character `xxxx-`). `emit` ports the
whole match for any rule whose expected secrets are shorter than 8 characters.

## Never print a fixture

osm is installed on the machine that runs these scripts: a secret in a tool result
is masked and registered in the vault, and later masked everywhere. Scripts print
`show(secret)` (four characters and a length) and never a whole value.
