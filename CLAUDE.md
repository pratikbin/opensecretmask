# osm — project notes

Claude Code and Pi adapters that swap secrets for format-preserving fakes before
the model reads them, and restore real values at external tool boundaries.

This repo held a Go CA-MITM proxy before commit `e2c2b38`. That code is gone;
`git log` has it.

## The one invariant

**A fake looks exactly like the real thing.** Same vendor prefix, same length,
same character classes. Never `[REDACTED]`, never a hash tag, never a
placeholder. An opaque token changes how the model reasons — it stops treating
the value as an Anthropic key and starts treating it as a hole. A same-shaped
fake preserves the plan.

Everything else in this codebase is negotiable. That is not.

## Module map

| Path | Owns |
| --- | --- |
| `hooks/register.ts` | Wiring. One `Vault`, seven `register*` calls. No logic. |
| `hooks/options.ts` | `PluginOptions` → typed `Options` |
| `hooks/env.ts` | `.env` parsing, comment- and quote-aware |
| `hooks/events/session-start.ts` | `.env` registration + persistence restore |
| `hooks/events/tool-call.ts` | The round trip, both directions |
| `hooks/events/prompt.ts` | The five channels that carry a prompt to the model, plus `prompt.compose` and `tool.describe` |
| `hooks/events/compact.ts` | `session.compact`, what the summarizer reads |
| `hooks/events/append.ts` | `session.append`, every row a conversation keeps |
| `hooks/events/agent-spawn.ts` | `agent.spawn` and `session.send`, the other-model boundary |
| `hooks/events/command.ts` | `/osm-secrets`: one bounded `real → fake` line per secret |
| `hooks/vault/index.ts` | The two-way map, and the ledger behind `/osm-secrets` |
| `hooks/vault/garble.ts` | The format-preserving fake |
| `hooks/vault/walk.ts` | Bounded deep traversal, binary-safe |
| `hooks/vault/persist.ts` | `$.store` backing, off by default since 2026-10-13; reconciles rather than overwrites |
| `hooks/detect/index.ts` | The scanner |
| `hooks/detect/prefix.ts` | Literal-prefix extraction |
| `hooks/detect/entropy.ts` | Shannon layer |
| `hooks/detect/suppress.ts` | Entropy scoring; capture-group shapes live in `rules/deny.ts` |
| `hooks/detect/span.ts` | How far one match reaches, so a keyword rule scans only slices |
| `hooks/detect/rules/*.ts` | 498 patterns: seven group files, then `genericRules` (in `builtin.ts`), which go last |
| `PATTERNS.md` | Format evidence, scanner research, corpus differences and Haiku live-test steps |
| `hooks/policy/boundary.ts` | `outbound`/`inbound`, where `ref` is stripped |
| `hooks/policy/model-facing.ts` | Arguments that must keep their fakes |
| `hooks/policy/budget.ts` | Failure fallbacks |
| `hooks/status.ts` | The start line and the pinned line, both pure |
| `.claude-plugin/marketplace.json` | The install source for `claude plugin install osm@opensecretmask` |
| `hooks/detect/rules/deny.ts` | What a capture-group rule must refuse |
| `corpus/corpus.json` | Upstream fixtures. Generated; see `THIRD-PARTY.md` |
| `corpus/baseline.json` | What we catch and where we knowingly differ |
| `corpus/betterleaks.json` | Pinned betterleaks catalog. Not in git: push protection rejects its test keys. `scripts/betterleaks/README.md` rebuilds it |
| `scripts/betterleaks/` | Classification, Go→JS translator, per-rule oracle, ReDoS gates, negatives, divergences. Its README says how to port a rule. Upstream's live key validation is left out on purpose: it sends keys to vendors |
| `scripts/core-check.ts` | Keyword, entropy, fixed-head and fake-fit checks, run by `unit-check.ts` |
| `CONTRIBUTING.md` | How to add a rule. Update its counts when `RULES` grows |
| `pi/index.ts` | Pi 1.3.0+ adapter, native summarizer integration, and UI ledger |
| `pi/tests/pi.check.ts` | Real Pi CLI/RPC + local HTTP wire tests, run with Bun |
| `package.json` | Pi package entry point and pinned development/test dependency |

Adding a rule source is one file in `rules/` plus one line in `rules/index.ts`.
No registry, no init-time side effects. Excluding a shape is one line in
`rules/deny.ts`, which is the same directory on purpose: 302 rules match a
whole value and need no exclusions, 196 match a context, and 11 of those have a
wildcard capture that takes whatever follows. What that wildcard must refuse is
a property of the rules, not a heuristic hidden elsewhere. Four rules (`Secret Field`,
`Secret Flag`, `Basic Auth Flag`, `URL Signature`) read any value after any
secret-looking name, so they get extra denials marked `field(...)`. Those lines
would refuse real values from the older rules (`Words joined` and `Filler` did,
in the corpus), so they stay off for them.

`types/claude-code*.d.ts` are the engine's own declaration files, vendored so CI
typechecks without a Claude Code install. Not our code. `.gitattributes` marks
them `linguist-generated`. Since 2.1.287 (mods GA) the engine writes them into
`.claude-plugin/types/` every time it loads the plugin, with its own
`.gitignore` and `tsconfig.json`. Refresh after an
engine update: start one interactive session (`claude --plugin-dir .`), quit
once the first line of `.claude-plugin/types/claude-code/index.d.ts` names the
new version, then copy `.claude-plugin/types/<name>/index.d.ts` over
`types/<name>.d.ts` for `claude-code`, `claude-code-tools` and
`claude-code-mcp`. Not `claude -p`: since 2.1.295 the engine writes no type
files in `-p` or SDK sessions, so a headless load leaves the old ones in place
and looks like nothing changed. Last refreshed from 2.1.358.

Mods are on by default since 2.1.287; `CLAUDE_CODE_ENABLE_FUNCTION_HOOKS` is
no longer needed. To run Claude Code with osm OFF (an e2e control), use
`--safe-mode`, which loads no installed or `--plugin-dir` plugin, or disable
the plugin through `--settings`. Setting the old flag to `0` is not a
verified off switch.

## Pi adapter

`pi/index.ts` imports the engine-independent detector, env parser, and vault.
Do not import Claude's `events/` or `policy/boundary.ts` into it. Pi uses
`tool_call` input mutation and `tool_result` replacement; mask `content`,
`details`, and `structuredContent`, not just visible text. Structured content
is execution-only: test it through a nested tool consumer, not `getMessages()`.

Use `context_with_system`, not `context`, to mask instructions. Plain `context`
excludes system messages and Pi restores its own prompt/tool state afterward.
`before_provider_request` covers subsequent forced-prompt/provider conversion.
Neither hook is a universal interceptor for other extensions' direct model calls.
Native compaction and branch summarization bypass the ordinary agent hooks;
reuse `compact` / `generateBranchSummary` with a best-effort masked `streamFn`.
If our summary handler fails, return nothing so Pi uses its default path.

Only built-in external tool names restore by default. Unknown tools keep fakes;
`--osm-restore-tools` is an explicit opt-in for trusted external custom/MCP tools.
Never opt a model-facing tool in. Codemode scripts keep fakes, while nested
`ctx.executeTool` calls restore at their own boundaries. Child sessions need
separate integration; the parent's vault is not automatically available there.

There is no Pi persistence. Reload/resume/fork leave old fakes stale; no mapping
is guessed and no secret is placed in `appendEntry`. Raw prompts and execution
metadata can still be stored by Pi itself.

**Pi must never block the user's workflow because masking failed.** The user
explicitly prioritizes usability over masking completeness. Pass original data
through on exceptions; do not replace prompts with notices, send empty payloads,
block tools, or cancel summaries. Restoration failures leave original arguments
alone. Unmasked secrets can reach models on this fallback, intentionally.

Pi calls the shared walker with a 64-level limit; Claude's default remains 12.
Whole Pi request envelopes include nested tool schemas: `sandbox_fanout` reaches
12 levels in an otherwise normal session. A preflight refusing the whole context
there dropped the user's prompt and made every turn read only the withholding
notice. The deep-schema regression asserts both prompt preservation and masking
of a credential in a schema beyond twelve levels. Over-budget leaves pass through.

Run `bun run check:pi` and `bun run test:pi`. The suite launches the pinned real
Pi CLI with isolated agent/session directories against a local scripted HTTP
endpoint. It asserts actual request bodies, restored filesystem writes, and
an unmasked control. No paid model call or user credentials. Override the CLI
with `OSM_PI_CLI=/path/to/dist/cli.js` to test another installed build. Keep its
filename `pi.check.ts`: Claude recursively discovers `*.test.ts` even outside
`tests/` and cannot load Bun's test APIs. Fault injection must load the fixture
and osm in one extension module root; separate extensions get separate Vault
class instances, so patching one would not exercise the other's failure path.

`bun run test:pi:wire` is the opt-in live-provider counterpart. Its separate
mitmproxy process (`scripts/wire-proxy.py`, shared with the Claude audit) terminates TLS on loopback, records
request bytes and decoded bodies without authorization headers or responses,
and forwards to the real hostname. `pi/tests/wire-live.ts` runs real Pi with
isolated config, the existing login, fabricated canaries, and osm off/on under
both SSE and `auto`. It requires control leaks, healthy masking in five channels,
and restored read/write round trips. A temporary CA is trusted only by child
Pi processes; no system CA install. Artifacts remain private under OS temp,
including a symlink to the existing login: never share the whole directory.
Real model calls consume quota. This is not the offline suite and does not
certify unrelated extensions or every provider. See README for prerequisites.

## Claude Code live wire audit

`bun run test:claude:wire` runs installed Claude Code with the shared independent
TLS recorder, fresh private config, fabricated canaries, and the existing login
kept out of capture files. `tests/wire/claude-live.ts` drives real stream-json
turns, a foreground subagent and built-in `/compact`; `tests/wire/mcp.ts` is a
real stdio MCP fixture. No provider URL override or system CA installation.
Prerequisites, safety, exact findings and limits: `tests/wire/README.md`.

The complete 2026-10-20 audit on Claude Code 2.1.304 / `claude-haiku-5-5` captured
19 successful HTTP requests and exposed five healthy-path gaps. A rerun on
2.1.332 after `prompt.compose`, `tool.describe` and the `/compact`
instructions fix (2026-11-30) leaves three, all with no hook to catch them:
the CLI's `--append-system-prompt` and a custom subagent's own system prompt
are added after `prompt.compose` runs (a probe plugin listed the sections and
neither appeared), and `agent.spawn` carries no field for the child's prompt;
`tool.describe` carries a description but no input schema, so a secret in a
nested schema description reaches the model. The live command intentionally
exits 1 on them. A 2.1.358 run (2026-12-25) shows the same three, directly and
through a local gateway. The runner drops an inherited `ANTHROPIC_BASE_URL`,
which otherwise carries the traffic past the proxy; `OSM_WIRE_GATEWAY` audits
such a gateway on purpose. OpenTelemetry with tool details or content on
exports real tool values. No hook covers that export.

Do not use `--safe-mode` for these controls: 2.1.304 also disables instruction
files, skills, classic hooks and MCP servers. Empty `--setting-sources` hid
project memory/skills too. Private config with `project,local` sources keeps the
fixture channels live. Child agents must finish before capture collection;
`run_in_background=false` avoids killing an unfinished child. After compaction,
SDK user messages can have string content rather than content-block arrays.
Missing controls or compact boundaries are inconclusive, not masking passes.

## Claude Code engine facts that shape the code

These are not style choices. Each one caused a bug.

**A skipped hook fails OPEN.** The engine skips a hook that throws *or
overruns its budget* and runs core in its place. For a masker that is worse
than being absent, so every hook answers for itself via `policy/budget.ts`.

A guard must cover our own work and never a `next()` call. An earlier version
wrapped `next()`, which charged every hook beneath us to our budget — a slow
unrelated plugin made osm drop the user's prompt and blame itself.

Every masking call is synchronous, so `guard` is a try/catch and not a timer.
A `guardAsync` with a real deadline existed for two months and never had a
caller; add one back only when an async hook actually needs it.

**`ref` pins the unmasked messages.** `next(e)` returns a `ref` naming the
messages core already built. Return it and core uses those verbatim — the
unmasked ones. Any rewritten result must answer without `ref`.

**A prompt has five doors, not three.** Beyond the three below, `skill.prompt`
carries a skill's expanded text — skill bodies are files on disk and reach the
model without passing `prompt.context` — and `session.receive` carries a
delivery before it is queued: a relay event, a peer's message, a Remote
Control prompt. That last one is a whole inbound path `prompt.submit` never
sees. Neither answers with a drop: `skill.prompt` owes the engine a prompt, so
it hands back an empty one, and `session.receive` answers `{ consumed }`,
which drops the delivery without queueing it.

**A compaction hands the transcript to a model.** `session.compact` is the one
place where everything the session ever held is read at once and turned into a
summary that survives every later turn. On a healthy session it changes
nothing, because the model only ever saw fakes; it exists so that a secret
arriving through a channel we do not hook cannot be laundered into something
durable. Rewriting a message means surrendering its `handle` — the engine
stands its own copy whole for a message that keeps one — so only the messages
that actually change give it up.

**A classic hook's context is a row, not a tool result.** A SessionStart or
UserPromptSubmit hook's `additionalContext` reaches the model by door
`hook-context` of `session.append`, which none of the named hooks see.
`scripts/append-e2e.sh` showed it on the wire: before `append.ts`, both
canaries reached the model with osm loaded, 11 request bodies each. Now
none do, and a same-shaped fake does. `session.append` sees every row a
conversation keeps, so it is also the catch-all for any door not yet named.
Two limits: an attachment's payload is "stored as made", so the transcript
file still holds the real value (same run: the canary stayed on disk), and
the engine skips a broken hook beneath `session.append` instead of raising
into our `.catch`, so that `.catch` is validated but never executed in a test.
A row cannot be refused, so the fallback stores a notice in place of the text.
Idea taken from `karanb192/claude-code-redact`, which hooks this event alone.
A nested `sub/CLAUDE.md` never reached the wire in `-p` even without a
plugin, so that door is untested.

**`claudeMd` rides in `prompt.context`, not `prompt.section`.** Instruction
files land in `prompt.context.blocks` under the name `claudeMd`.
`prompt.section` carries `memory` and friends. Both are needed; hooking only
one leaves a live channel.

**Three model-facing fields on a tool result, not two.** `result`, `text`, and
`context` — the last carries a PostToolUse hook's additional text straight to
the model where the user never sees it.

**An option reaches the plugin only if the manifest declares it.**
`register(on, options)` receives the fields of `.claude-plugin/plugin.json`'s
`userConfig`, and nothing else. Without that block the engine passes `{}`, a
user's `pluginConfigs.osm.options` is ignored, and every option silently uses
its default. Every option here was dead until 2026-09-16 for exactly that
reason. Adding an option means adding it in two places: `hooks/options.ts` and
`userConfig`.

**A `userConfig` default beats the module's own fallback.** The engine fills a
declared option from the manifest before `register()` sees it, so the fallback
in `options.ts` only fires where the manifest does not reach: a `--plugin-dir`
run, a test harness. The two disagreed for months — `persist` read `false` in
`options.ts` and `true` in the manifest — which meant the code behaved one way
in development and another in production, and said the wrong thing when read.
They now agree, and `unit-check.ts`'s `OPT` block asserts every declared
default against its fallback, so the next divergence fails a check instead of
becoming folklore.

**A capture group is not evidence; a prefix is.** `sk-ant-…` is a key by
construction, but a context-bearing rule takes whatever sits right of
`PASSWORD=`, and the session store showed what that collects: `${DB_PASSWORD}`,
`[MASKED-0001]`, the literal word PASSWORD out of a documented DSN, a UUID,
a 1Password `op://` reference read off a documentation page, this
repository's own rule source read back as a value, and — `\S{8,}` does not
stop at whitespace that is not there — a second `NAME=value` glued onto the
first with no separator, which reads as one token and defeats `Secret
reference` because the whole capture is no longer a bare locator. Only `group > 0`
matches run through `trimCapture` and `isPlaceholder`, and both the raw and the
trimmed form are tested, because trimming removes the very brackets that make a
reference recognisable. Plain hex and digit runs are deliberately NOT
suppressed there: under an explicit credential name they are usually real.

**A prefix gate must see every prefix, not the first one to match.** The
scanner learns which rules can fire from one regex over every rule's literal
prefix. Written as a plain alternation, it consumed text: `https://` matched
first at the start of every Slack or Discord webhook URL, so the gate never
recorded `https://hooks.slack.com/services/T` or `https://discord`, and `xox`
hid `xoxe-` the same way. Four rules never ran from 2026-09-16 (`7b36dfe`) to
2026-10-13. Any of those webhooks or tokens that a `.env` file did not
register reached the model as is. No check caught it, because every hit check fed a rule its own value with
nothing in front of it. The gate is now a lookahead tried at every position,
longest prefix first, and each found prefix also marks the shorter prefixes it
starts with. `GATE` in `unit-check.ts` asserts every prefix is found in text.
Found by running `karanb192/claude-code-redact`'s fixtures through `scan`.

**A keyword is a gate, so the regex must imply it.** A rule with `keywords`
runs only when one is in the lowercased text. A keyword that a match can do
without is a silent miss. `scanUngated` and the oracle's `keywords` test check it.

**A keyword rule scans slices, not the text.** `span.ts` reads how far a match
and its lookarounds reach, and the rule runs only around keyword hits. A source
it cannot bound (an unbounded quantifier, the `u` flag, `^` without `m`) scans
the whole text, so keep the quantifiers bounded.

**A bare provider assignment needs a digit and a letter.** A vendor name beside
a plain value is no evidence: `finnhub = "InternationalMarkets"` passed on
entropy alone. Where no credential word or fixed head backs the match,
`translate.ts` requires both (`LOOKS_RANDOM`).

**The fixed head, not the literal prefix, is what a fake keeps.**
`literalPrefix()` is the text a pattern must begin with, and the prefix gate uses
it. `fixedHead()` in `prefix.ts` reads further: every leading element that is a
literal or a small choice, up to the first quantified or open-ended one.
`gh[pousr]_[A-Za-z0-9_]{36,}` has the prefix `gh` and the head `gh[pousr]_`. A
fake copies the head, so the model still reads `ghp_`, not `ghl_`. A head never
holds a quantified element, an optional group or a class of more than eight
characters, because copying those would leak bits of a random body. The
Anthropic fake read `sk-ant-xyz12-…` until 2026-12-08, because the key type sat
inside a class. A vendor with a few known types lists them as a literal
alternation (`sk-ant-(?:api03|admin01|oat01|ort01|sid01)-`) and keeps a generic
rule after it, so nothing that matched before stops matching. A JWT head is
`eyJ`: all three characters, since every JSON object opens that way in base64.

**`garble` copies structure, not only the head.** A PEM marker line
(`-----BEGIN … KEY-----`) is kept only for a value that opens as a private key;
the same text inside another secret is secret characters and is randomised. A
`\n`, `\r` or `\t` escape is copied whole, so a key inside a JSON string still
parses. A body whose letters all sit in a-f, or all in A-F, mixed or not (16 characters
or more) gets a hex fake, so a hex key stays hex. Digits stay digits, case stays case, and `-`, `_`
and `.` stay where they were.

**A field rule is wide on purpose and guarded in four places.** `Secret Field`
takes the value after any name that holds `password`, `secret`, `token`,
`api key` and the like, in quotes or not. (1) The name must start at a word edge
and end at the separator, so `max_tokens`, `secretRef`, `tokenizer` and
`monkey` never reach it; CSRF, public and pagination tokens are named out. (2)
The value needs 12 characters, a letter, and a digit or symbol or both cases; from
8 to 11 it needs a letter, a digit, and a symbol or both cases. A word, a type
name or a timestamp is not taken; that is why the rule runs
case-sensitive and spells its words with `anyCase`. (3) The `field(...)` lines in
`deny.ts` refuse code (`process.env.X`, `getSecret()`), slugs, paths, templates
and filler. (4) The value is read inside a lookahead and read back with `\1`, so
a value that fails its ending is dropped, not retried at every shorter length
(2 MB of `PASSWORD=` repeated: 160 ms without it, 85 ms with it). Measured on three
months of transcripts in PATTERNS.md.

**A label re-derived after the fact is a guess, not a record.** `mask()` used
to learn a new secret's rule name by re-scanning the bare captured value on
its own — `scan(secret, cfg)[0]?.rule ?? 'detected'` — after the surrounding
text that made it a match was already gone. That reproduces a whole-value
rule (`sk-ant-…` still looks like itself alone) but never a context rule:
`PASSWORD=(\S{8,})` needs `PASSWORD=` in the scanned text to fire, and the
extracted value alone does not have it. So every secret any of the eight
context rules ever caught — including a real one — came back labelled
`detected`, indistinguishable from "no rule recognises this at all". Two
rounds of deny-rule fixes (URI references, chained assignments) kept the store
filling with `detected` entries anyway, because the bug was never which
values got flagged; it was that the label carried no information once made.
`mask()` now takes the rule from `scan(text, cfg)`'s `Finding`, computed while
the context is still there, and threads it straight to `maskOf()`. `detected`
cannot be produced by any code path anymore — an entry still carrying it in
the store predates this fix and its label was never trustworthy to begin
with, which is a purge, not a rule you can point to.

**A restored entry must carry its provenance or every row reads alike.**
`adopt()` once stamped each restored pair `literal / store / now`, so after a
`/reload-plugins` all thirty-four rows of `/osm-secrets` said the same thing at
the same second. `Entry` now carries `rule`, `where` and `firstAt`, and a row
whose store predates them says "earlier session" rather than inventing one.

**The store is shared, and the vault only grows, so a save must reconcile.**
`~/.claude/plugins/store/osm_<key>-<hash>.json` is one file per machine, not
per session, and two Claude Code sessions on the same repo write it
concurrently. A vault never drops an entry it once adopted, so a session whose
in-memory copy predates another session's purge would, on its own next save,
write everything it still holds — including the purged entry — straight back.
Demonstrated twice in one day: hand-purging the store is close to pointless
while a second session is running, because that session's routine save
silently undoes it a few tool calls later.

`save()` no longer overwrites. It rereads the store, keeps whatever identity
is already there, drops nothing, and adds only what this session holds that is
new to both the disk and to what this session itself last knew (`known` in
`persist.ts`, seeded by `load()`). An identity in `known` but missing from a
fresh read is a purge to respect, not damage to repair. A read that fails
skips the whole save rather than being read as "disk was empty" — that would
silently erase whatever a concurrent session had written. The write is a compare-and-set
(`ifVersion`, engine 2.1.333+), so a purge that lands between the read and the
write beats the save, which retries on the next tool call.

**The log channel wraps, so a column table is not a table.** `$.ui.log` draws
one line that the terminal folds at its own width, and a ledger row holds a PEM
key with newlines in it. `/osm-secrets` bounds every field and prints one line
per secret instead; an aligned table survived the tests and fell apart on a
real session's 34 entries.

**Provenance is metadata, not a secret, so it is truncated rather than
elided.** `/osm-secrets`'s row also carries `rule · where` (or `rule ·
file:key` for an `env` secret — `register()` always sets `where` to the file
itself, so showing both would spend half the row's budget saying the same
path twice) and how long ago the secret was first seen, from `LedgerEntry.at`.
Unlike a secret's own preview, which must keep its true length recognisable,
provenance carries no format to preserve: a plain cut at `PROV_CELL`
characters is enough, because a rule name or a file path losing its tail costs
nothing a user needs.

**A command's `{ text }` is model-facing.** `command.run` output lands in the
transcript the model reads, so `/osm-secrets` answers `{}` and draws its rows
with `$.ui.log`, which the engine shows dim and never sends to the model. The
command is declared from `session-start.ts` rather than its own hook, because
`$.command.register` must be called in the file that declares the hook.

**An empty secret is not useless, it is catastrophic.** `mask()` substitutes
with `split`/`join`, and every string contains `""`, so one empty entry cuts
between every character and rejoins them around the fake. A prompt becomes a
wall of one token repeated per character, the engine skips `prompt.context`
and `prompt.section` for size, and the session is unusable until the store is
cleaned — a reload alone does not help, because the entry is re-adopted.

The one that shipped came from the store: `load()` dropped an `env` entry only
when its key read `undefined`, and a key emptied to `KEY=` reads `""`, which is
not `undefined`. `adopt()` took it unguarded.

Three doors lead into the map — `register()`, `maskOf()` and `adopt()` — and
all three now check `MIN_SECRET_LEN`, as does `load()` before it resolves
anything. `register()` always did. `maskOf()` is public and mints on the spot,
so it stayed open until the tests went looking for it.

**The harness must run the shipped configuration.** `hook-check.ts` passed
`{}` to `register()`, which while the defaults disagreed meant every hook test
ran with `persist: false` against a manifest shipping `true`. The restore path
never executed under test, and the empty-secret bug — which arrives only
through `load()` — could not be caught at the hook layer however many checks
were added. Now that `options.ts` mirrors the manifest, `{}` *is* the shipped
configuration. Since 2.1.287 the hook tests run under `claude plugin test`,
where the engine loads the plugin from its manifest, so they get the shipped
options by construction. Since `persist` ships off, a test that needs the store
read says so with `{ options: { persist: true } }`; a store test without it
passes because the store is never read.

**`agentId` is camelCase.** The classic-hook spelling `agent_id` reads
`undefined`.

**Restoring is for external boundaries only.** A value another model reads is
not one. `agent.spawn` is the general guarantee — every subagent dispatch goes
through it whatever tool triggered it, so a tool-name list can never be the
only answer. `model-facing.ts` additionally keeps the real value out of the
Agent tool's recorded arguments.

**"Opaque payload" is a property of the string, not of its key.** `walk.ts`
once skipped subtrees by key name (`data`, `base64`, …) to avoid garbling
images. That made `{ data: { apiKey: "sk-ant-…" } }` reach the model
unmasked — a fix for one problem became a leak. Test the leaf: long,
whitespace-free, base64 alphabet.

**The plugin masks its own development, and a model cannot tell.** osm is
installed on this machine, so a session editing this repo reads every tool
result through osm's own `outbound`. A value registered once — from a fixture
`.env`, from a scenario run, from anything — is replaced in *all* later tool
output, including the source of the plugin itself. A model that reads a
masked file believes the fake is the text, and writes the fake into new code.

That already happened. The word `PASSWORD` was registered as a literal secret,
persisted, and thereafter every occurrence came back as an eight-letter garble
of the same shape. Some session copied it into `env.ts`'s `SECRETISH` and into
`builtin.ts`'s `Environment Variable Secret` rule, then into README and into
every e2e fixture's variable name — self-consistently, which is why no test
caught it. Both regexes still carry it. See Open items.

Two consequences when working here:

- A literal you cannot explain is suspect. Check it against `/osm-secrets` or
  the store before treating it as intentional.
- You cannot type the fake back. An Edit argument goes through `inbound`, which
  restores a fake to its secret, so the file receives the real word and the
  sentence you meant to write changes under you. Name the file and line
  instead of quoting the garble.

## Vault lifetime

Module memory, one load of the plugin.

| Action | Vault | Result |
| --- | --- | --- |
| `/clear`, `/compact` | kept | Safe |
| `/reload-plugins`, hook edit | new | Old fakes dead |
| `--resume`, `--continue`, fork | new | Old fakes dead |

"Dead" means the model writes an old fake into a tool call, the hook does not
recognise it, and the tool gets the fake. The command fails against an invalid
credential. No secret leaks — safe for privacy, wrong for usability.

`persist: true` (off by default since 2026-10-13, because a `literal` entry
puts a secret at rest in plaintext) fixes it via `$.store`, with a deliberate split: an `env` entry
stores only `{fake, file, key}` plus how it was first found, and never expires, because the secret is
already in `.env` and gets re-read. A `literal` entry stores the value itself
and expires after `retentionDays` (default 120). Only `literal` puts a
previously-transient secret at rest, which is why only it has a window.

The store is `~/.claude/plugins/store/osm_<key>-<hash>.json`, written with mode
644 in a 755 directory. The plugin cannot change either: `$.fs` has no chmod.
README's "Hardening this on a Mac" tells the user to tighten the directories
instead, because the engine rewrites the file.

## Build and test

```sh
bun run scripts/unit-check.ts                          # 1254 pure-logic checks
claude plugin test .                                   # 18 hook tests, real engine, no login
bun run scripts/corpus-check.ts                        # our rules vs upstream fixtures
bun run scripts/fetch-corpus.ts                        # refresh corpus/, needs network
bun run scripts/betterleaks/check.ts                   # upstream Match/NoMatch per ported rule
bun run scripts/betterleaks/redos.ts                   # performance gates
npx --yes --package typescript@7.1.2 tsc -p tsconfig.json  # NB: --package, see below
bash scripts/local-e2e.sh                              # real model, 3 passes
bash scripts/scenario-e2e.sh                           # 11 scenarios in tmux, 25 checks
bash scripts/sandbox-e2e.sh                            # real model, throwaway box
bash scripts/wire-e2e.sh                               # what actually left the machine
bash scripts/append-e2e.sh                             # the doors that are not tool results
bash scripts/send-e2e.sh                               # SendMessage to a session without osm
```

`npx typescript@7 tsc` fails — the package's bin is `tsc`, not `typescript`, so
npx reads `tsc` as a source file and tsc answers `TS5042: Option 'project'
cannot be mixed with source files`. TypeScript 5 said "could not determine
executable to run" instead. `--package` is required either way.

`scripts/scenario-e2e.sh` also runs the fail cases, because a masker that
breaks must break closed. `stale` gives the model a fake no vault has minted,
the shape a transcript carries after a resume, and the tool must receive that
dead fake rather than a guess. `broken` runs a sabotaged copy whose `mask()`
throws, and the refusal must come from the plugin: a silent pass means the
engine skipped the hook and served the real result. `validate` and `noload`
need no model and catch the failure with no symptom, where the module is
rejected, no hook loads, and every other scenario quietly reports the
control's answer.

The expanded-pattern live test uses `scripts/pattern-live.mjs` to prepare 59
fabricated credentials and 106 harmless lookalikes. The procedure in
`PATTERNS.md` drives Claude Haiku 5.5 in tmux, checks `/osm-secrets`
after each file, and verifies the recorder's bodies plus a local grep round
trip. It runs locally with persistence off; it needs no sandbox service.

**In-process checks cannot answer "did it leave masked".** Every unit and hook
check asserts that our hook *returned* a fake. None can show the
engine *sent* one — a skipped hook fails open and a returned `ref` makes core
serve the messages it already built, and both look fine from inside. The only
ground truth is the request body, which `scripts/wire-e2e.sh` reads by putting
`scripts/wire-recorder.ts` in `ANTHROPIC_BASE_URL`. No CA and no TLS
interception: the engine already honours that variable, which is how the
sandbox scripts reach OpenRouter.

It asserts three things, and the third is what makes the other two mean
anything: the canary appears in no request body, a same-shaped fake appears in
one, and a control run with no plugin *does* leak the canary. Without the
control, a model that never read the file scores identically to a model that
read a fake.

Two traps it already walked into. The shape assertion first demanded a literal
`api03`, which a healthy mask fails: `garble` preserves character classes, not
text. And the runner printed the model's answer, so the canary came back
through the caller's tool result and was registered in the host store the
sandbox existed to protect — output is a channel too.

### `claude plugin test` traps

`tests/register.test.ts` runs the plugin in the real engine, offline. Hooks a
test registers with `on` sit beneath the plugin and play Claude Code. Four
ways a test passes without testing anything:

- An op stub (`fs.read`, `ui.log`, `ui.status`, `command.register`, …) must
  answer `{ value }`. A bare return is silently skipped, and skips are only
  reported on failure. `tsc` on `tests/` catches the shape.
- A refused compaction has no `messages`, and `JSON.stringify(undefined)`
  contains no key, so it passes every `not.toContain`. The `compact()` helper
  asserts there is no `skip` first.
- The engine rejects non-plain data (`not plain data: Error`), so a throwing
  getter cannot make `mask()` fail. Use malformed plain data (`text: 5`).
- Register the stubs before the first `$` call.

### e2e traps

Five things make a runner look broken when it is not.

- `--allowedTools` is variadic, so a prompt after it parses as a tool name.
  Pass the prompt on stdin.
- A prompt asking the model to write a credential to a file is refused as an
  exfiltration pattern. Observe the restore direction with `grep -c` instead.
- The `Read` tool needs explicit approval for a `.env` file. Put the same value
  in a normal file for the model to read.
- `--plugin-dir` takes the directory holding `.claude-plugin`. From inside the
  clone that is `.`.
- With `persist` on, a run writes its fixture credentials into the real host
  store, because `$.store` is per-plugin, not per-fixture. It shipped on until
  2026-10-13, so an older machine's store already holds them. The
  store on a machine that has run the matrix is mostly dead scenario keys, and
  anything registered there keeps being masked in later sessions.

## Open items

- Under `sec-default` (Team/Enterprise, or any machine with managed
  settings), three channels skip osm. The built-in mod seats itself outermost
  and continues `prompt.section`, `prompt.context` and `skill.prompt` past the
  user tier, so CLAUDE.md, memory and skill bodies reach the model unmasked.
  `tool.call`, `prompt.submit` and `session.*` still pass through osm.
  `allowManagedModsOnly` refuses osm entirely, and `agent.spawn` of an
  org-provided agent also skips it. Source:
  `anthropics/claude-code/mods/sec-default/README.md`. Read from the source,
  not reproduced: reproducing it needs a system-wide managed-settings file.
  The fix is for the org to deploy osm in `prependPlugins`.
- Secret-shaped JSON property *names* are not masked. Values only. Rewriting
  keys needs two-way collision handling for a case that barely occurs.
- A partial fake does not restore; prefix matching needs false-positive guards.
- No PII group. SSN sits in `builtin`. Email/phone/card would have to default
  off, since agent prompts carry user data on purpose.
- A classic hook downstream of us receives the restored value, and the engine
  writes its stdout verbatim into the transcript JSONL. Observed with a
  `PreToolUse` rewriter. What the model reads of a hook's context is now
  masked by `session.append`; the stored payload is not, and nothing the
  plugin can do from inside reaches it.
- A developer's store fills with values this repository's own test runs
  produced: scenario fixtures, corpus strings, and any credential-shaped
  literal that passed through a tool result. They keep being masked in
  unrelated sessions. There is no reaper and no purge command; see the e2e
  traps above.

## Attribution

Suppression shapes and the binary skip list adapted from
`ray-amjad/awesome-claude-code-function-hooks` (MIT).

The `session.append` hook's idea, and six patterns (Slack webhook, Azure
storage key, the 48-character OpenAI key, the truncated private key, the
`Basic`/`Token` authorization schemes, AWS `ABIA`/`ACCA`), adapted from
`karanb192/claude-code-redact` (MIT). Its rule fixtures also exposed the
prefix-gate bug fixed in `detect/index.ts`.

<!-- entire-agent:begin -->
Read .entire/agent-guide.md for this repository's workflow, source inspection, and verification guidance.
@.entire/agent-guide.md
<!-- entire-agent:end -->
