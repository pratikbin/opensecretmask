# osm

**Keep your API keys out of the model, without breaking what the model can do.**

A [Claude Code](https://claude.com/claude-code) plugin and a
[Pi](https://pi.dev) extension. They share the detector and vault: secrets become
format-preserving fakes before the model reads them, and real values are restored
at external tool boundaries. See [Pi support](#pi-support) for its installation
and different restoration policy.

**Known Claude Code gaps:** a live HTTPS audit on 2.1.358 masked 13 of 16
channels. Three have no hook and reach the model unmasked: `--append-system-prompt`,
a custom subagent's own system prompt, and text inside an MCP tool's input schema.
OpenTelemetry export is a separate path: with `OTEL_LOG_TOOL_DETAILS` or
`OTEL_LOG_TOOL_CONTENT` on, Claude Code sends real tool values to your collector.
See the [network audit](tests/wire/README.md#rerun-2026-12-25). Do not treat osm as
complete coverage.

![Installing osm, then watching Claude read a credential file and report a fake](.github/assets/osm-demo.gif)

A real session, not a mock-up: the plugin is installed, a file holding
`sk-ant-api03-Kv8Tz2…` is written and `cat`-ed, and the model answers with a
*different* 74-character key of the same shape. `/osm-secrets` prints the pair.
Recorded by [`scripts/record-demo.sh`](scripts/record-demo.sh).

```mermaid
flowchart LR
    ENV["<b>.env</b> / tool output<br/>sk-ant-api03-Kv8Tz2…"]
    MASK["<b>mask</b>"]
    MODEL["<b>Claude</b><br/>sk-ant-bpc23-VpONd6…"]
    REST["<b>restore</b>"]
    SHELL["<b>your shell</b><br/>sk-ant-api03-Kv8Tz2…"]
    VAULT[("vault<br/>fake ⇄ real")]

    ENV --> MASK --> MODEL --> REST --> SHELL
    MASK -.-> VAULT
    VAULT -.-> REST

    classDef real fill:#1f6f43,stroke:#2ea16a,color:#fff
    classDef fake fill:#7a4b16,stroke:#c98a3a,color:#fff
    class ENV,SHELL real
    class MODEL fake
```

## Why a fake and not `[REDACTED]`

A fake keeps the vendor prefix, the length and the character classes of the
real value: `sk-ant-api03-Xk9…` becomes `sk-ant-nvd59-RAT…`.

`[REDACTED]` tells the model something is *missing* — it stops treating the
value as an Anthropic key and starts treating it as a hole. A same-shaped fake
preserves the plan, so the model writes the command it would have written
anyway. This is the whole point of the project.

## Install

Needs Claude Code **2.1.333+**, where mods are on by default and the store has compare-and-set.

```sh
claude plugin marketplace add pratikbin/opensecretmask
claude plugin install osm@opensecretmask
```

<details>
<summary>Running from a clone (for working on the plugin itself)</summary>

```sh
git clone https://github.com/pratikbin/opensecretmask ~/.claude/osm
cd ~/your-project
claude --plugin-dir ~/.claude/osm
```

`--plugin-dir` takes the directory holding `.claude-plugin/plugin.json`. The
plugin key becomes `osm@inline`, which keeps its own settings and store file.

</details>

## Pi support

Requires **Pi 1.3.0+**; verified against 1.3.0. From a clone:

```sh
# Try it for one invocation, from your working project:
pi -e /absolute/path/to/opensecretmask/pi/index.ts

# Or install the local package for future sessions:
pi install /absolute/path/to/opensecretmask
```

The Pi adapter in `pi/index.ts` shares `hooks/detect/`, `hooks/vault/`, and
`hooks/env.ts` with Claude Code. It reads `.env` and `.env.local` at session
start, masks tool results and the complete request context (including system
instructions), and applies a second mask to the outgoing provider payload.
Native compaction and branch summarization use a masking stream function.
`/osm-secrets` shows rule, origin, and counters through Pi's UI, without
putting credential values or the ledger into model context.

**Restoration is conservative.** Built-in external tools (`read`, `bash`,
`powershell`, `edit`, `write`, `grep`, `find`, `ls`) receive real values.
Other tools keep fakes: an unknown tool might send its arguments to another
model. This includes subagent prompts and codemode source. Codemode's nested
tool calls restore at their own external boundaries.

To let a trusted custom or MCP tool use credentials, explicitly name it:

```sh
pi -e /absolute/path/to/opensecretmask/pi/index.ts \
  --osm-restore-tools 'mcp__your_server__external_operation'
```

Never add subagent, messaging, classifier, or other model-facing tools to that
list. Names refer to the tools as Pi registers them, not their display labels.

**Pi-specific limits:**

- No vault persistence yet. Resume, fork, and `/reload` create a new map; old
  fakes stay fake rather than being guessed back into credentials. Re-read
  the source to obtain a usable fresh fake. Claude's `persist` option does
  not configure Pi.
- This protects model-bound content, not all data at rest. Pi can still store
  raw user prompts, system instructions, and execution metadata in its own
  session files. osm does not rewrite existing transcripts.
- Child agents need their own masking extension and a mapping strategy if
  they must use a parent's fake. Installing osm in the parent does not prove
  protection inside every third-party child agent.
- Direct model calls made by other extensions, and changes made by later
  hooks, are outside the guaranteed boundary. Custom providers must honor
  Pi's request hooks. Load only trusted extensions.
- Pi uses the shared detector's default settings (entropy off). Claude's
  configuration table below applies to Claude Code only.
- **User experience takes priority.** Masking is best effort: on failure,
  original prompts, tool results, and provider payloads pass through unchanged.
  osm does not block tools, replace prompts, or cancel summaries. Failed
  restoration leaves the original arguments (possibly still fake) in place.
  This deliberately allows unmasked secrets to reach a model when masking
  cannot run. Pi allows 64 traversal levels to accommodate nested tool schemas;
  leaves beyond that limit or the shared string-size limit pass through.

### Test against the real Pi CLI

```sh
bun install --frozen-lockfile
bun run check:pi
bun run test:pi
```

The suite starts the **actual Pi CLI** through its RPC client, uses real
built-in tools, and records the HTTP bodies Pi sends to a local
OpenAI-compatible SSE endpoint. The endpoint scripts model responses, not
Pi behavior: no paid model calls or login are needed. It checks same-shaped
fakes, restoration, a plugin-free leaking control, nested tools, actual
codemode, parallel calls, failure handling, compaction, branch summaries,
reload, resume, and UI-only command output. Each run uses an isolated Pi
agent directory and fabricated credentials; temporary artifacts remain in
the OS temp directory. Request headers are not recorded.

By default it tests the pinned development dependency, Pi 1.3.0. To test
another installed Pi build:

```sh
OSM_PI_CLI=/absolute/path/to/pi/dist/cli.js bun run test:pi
```

This verifies the real engine and its OpenAI Chat Completions transport,
not the behavior of a live LLM or every provider/subagent extension. Tests
live in `pi/tests/pi.check.ts`: the explicit filename keeps Claude Code's
recursive `*.test.ts` discovery from trying to run Bun tests.

### Inspect real provider traffic through an HTTPS proxy

This is a separate, opt-in live test, not the scripted endpoint above. It uses
real model calls and your existing Pi login, so it can consume subscription
quota or incur API charges.

```sh
# Install/cache the isolated proxy tool using your existing Python runtime.
uv tool run --python python3 --from mitmproxy==12.2.3 mitmdump --version
bun run test:pi:wire
```

```text
real Pi CLI + osm → local HTTPS inspection proxy → real provider
                         │
                         └─ raw request bytes + decoded JSON, no auth headers
```

The default is `openai/gpt-6-luna` through `api.openai.com`, using both SSE and
Pi's default `auto` transport. Each transport runs a plugin-disabled control
followed by osm enabled. The separate proxy records HTTP requests and outbound
WebSocket messages, including compressed HTTP request bytes. Assertions require
original fabricated credentials in the controls, no originals and same-shaped
fakes with osm, actual read/write tool execution, and originals restored in the
output file. It checks prompt, system, file, `.env`, and deep-schema channels.
A missing capture, provider error, skipped tool, or failed assertion fails the run.

Overrides: `OSM_PI_CLI` selects another Pi CLI; `OSM_WIRE_PROVIDER`,
`OSM_WIRE_MODEL`, and `OSM_WIRE_HOST` select a provider/model and its actual
network hostname; `OSM_WIRE_AGENT_DIR` selects the existing login directory;
`OSM_MITMDUMP` selects an installed `mitmdump`; `OSM_WIRE_PORT` changes the
loopback proxy port (default `18789`). Keep the model's original base URL so
the test does not change provider routing or authentication behavior.

Only the spawned Pi processes trust the temporary CA via `NODE_EXTRA_CA_CERTS`.
No system certificate or normal Pi settings are changed. The isolated agent
uses a symlink to your existing `auth.json`; normal OAuth refresh may update
that file. Other extensions, MCP servers and context files are disabled, except
osm and the deep-schema fixture. This does not certify every installed extension
or its direct model calls.

The command prints JSON verdicts and a private OS-temp artifact directory, not
credentials or model output. Captures and CA keys remain there for inspection;
**do not share the directory wholesale**. It includes a symlink to your login,
and request bodies can contain unmasked values (intentionally in controls).
Directories are mode `700`; capture files are mode `600`. The proxy stops after
each scenario. A passing run covers these healthy paths, not arbitrary detector
coverage or the deliberate fail-open behavior on masking errors.

The remaining sections describe the Claude Code adapter unless stated otherwise.

## What you see

A masking plugin is otherwise silent, so it reports three things.

**At session start** — what is watched, and what is off:

```
osm: masking (2 secrets from .env, .env.local, 498 rules, entropy on)
```

**Pinned under the prompt** — the round trip actually closing. `masked` counts
values swapped on the way to the model, `restored` counts fakes swapped back on
the way into a tool. Before anything is found it reads `osm: watching`.

```
osm: 3 secrets · 12 masked · 4 restored
```

**`/osm-secrets`** — every secret this session, beside the fake it wears:

```
osm: 3 secrets this session (real → fake)
1. sk-ant-api•••i05rP (53) → sk-ant-loz•••kG8uT (53)  Anthropic API Key · Bash  (3m ago)
2. ghp_1a2B3c•••VwXyZ (40) → ghn_6b0H6u•••NqZeA (40)  GitHub PAT · /repo/.env:GH_TOKEN  (1h ago)
3. -----BEGIN•••Y----- (72) → -----BEGIN•••K----- (72)  Private Key · Read  (2d ago)
```

Each value keeps its ends and states its true length — enough to match a row
against your `.env` without printing the credential. Then the rule, then the
origin: a tool name, or `file:key` for a session-start registration.

> **The model never receives this list** — it goes out through the engine's
> user-only log channel. It *is* on your screen and in the debug log, so treat
> a shared terminal recording accordingly.

## How it works

Claude Code exposes mod hooks at each boundary where text moves between
you, the model and the outside world. `osm` sits on eleven of them.

```mermaid
flowchart LR
    TOOLS["Read · Bash · Grep<br/>WebFetch · Write · MCP"] -->|tool.call ↑| MODEL
    PROMPT["what you type"] -->|prompt.submit| MODEL
    CTX["CLAUDE.md · memory"] -->|prompt.context<br/>prompt.section| MODEL
    DISK["skill bodies"] -->|skill.prompt| MODEL
    RELAY["relay · peer<br/>Remote Control"] -->|session.receive| MODEL
    PAST["the transcript"] -->|session.compact| MODEL
    ROWS["every stored row<br/>nested CLAUDE.md · hook context"] -->|session.append| MODEL

    MODEL(["Claude<br/><i>sees fakes only</i>"])

    MODEL -->|tool.call ↓<br/><b>restore</b>| OUT["your shell<br/>the real value"]
    MODEL -->|agent.spawn<br/><b>stays fake</b>| SUB(["subagent"])

    ENVF[".env at startup"] -.->|session.start| V[("vault")]

    classDef m fill:#7a4b16,stroke:#c98a3a,color:#fff
    classDef r fill:#1f6f43,stroke:#2ea16a,color:#fff
    class MODEL,SUB m
    class OUT r
```

| Hook | Direction | Action |
| --- | --- | --- |
| `session.start` | — | Registers credentials from the session's `.env` files |
| `tool.call` ↑ | world → model | Masks `result`, `text` and `context` |
| `tool.call` ↓ | model → world | Restores fakes in tool arguments |
| `prompt.submit` | you → model | Masks the prompt you typed |
| `prompt.context` | files → model | Masks `claudeMd`, where instruction files land |
| `prompt.section` | memory → model | Masks `memory` and the other sections |
| `skill.prompt` | disk → model | Masks a skill's expanded prompt |
| `session.receive` | outside → model | Masks a relay, peer or Remote Control delivery |
| `session.compact` | transcript → model | Masks what the summarizer reads at `/compact` |
| `session.append` | any row → model | Masks every row a conversation keeps, before it is stored and sent: the catch-all for doors the others do not name |
| `agent.spawn` | model → model | Masks the task text handed to a subagent |

One `tool.call` registration covers Read, Bash, Grep, WebFetch, Write, the
Agent tool and every MCP tool — it matches the event, not a list of tool names.

**A value another model reads is not an external boundary.** Restoring is for a
`Bash` command or a `Write`, never for a subagent's task text. Two layers hold
that line: `agent.spawn` masks every subagent dispatch whatever tool triggered
it, and `policy/model-facing.ts` keeps the real value out of the Agent tool's
recorded arguments on the way there.

## What it detects

Two layers, different on purpose.

**Registered secrets — exact match.** At `session.start` the plugin reads the
session's `.env` files. A value qualifies on its *name* (`*_KEY`, `*_TOKEN`,
`*_PASSWORD`, …) or on its shape. So a credential with a dull name is caught,
`PORT=3000` stays readable, and shapeless values like
`DB_PASSWORD=zezyhd4-esvgwsw-islmz` are covered.

**Detection rules — best effort.** 498 patterns in seven files under
`hooks/detect/rules/`, covering model providers, agent tools, cloud infrastructure,
and developer services. Distinctive formats work in JSON, file contents and bare
tokens; unprefixed values need explicit credential context.

Many of them are ported from [betterleaks](https://github.com/betterleaks/betterleaks).
Its live key validation is left out on purpose: no key is sent to a vendor to see
whether it works.

A rule is gated on a literal vendor prefix (`sk-ant-`, `ghp_`) or on a keyword
such as the vendor's name. Thirty-one have neither and run on every string,
including these shape and context rules:

| Shape | Example |
| --- | --- |
| Credential in a URL | `postgres://user:PASS@host` |
| Auth header | `Authorization: Bearer …` |
| Assignment | `DD_API_KEY=…`, `aws_secret_access_key = "…"`, `PGPASSWORD=…` |
| Secret-named field | `"password": "…"`, `secret: …`, `x-api-key: …` |
| CLI flag | `--token …`, `--password=…`, `curl -u user:…` (password only) |
| Signed URL | `?sig=…`, `X-Amz-Signature=…` |
| Private key block | PEM or PGP, the whole block |
| JWT | a signed `eyJ…` token |

A context rule masks only its capture group, and that group is checked before
it is trusted — quotes and commas trimmed, and anything that merely *names* a
credential dropped: `${DB_PASSWORD}`, `$ANTHROPIC_API_KEY`, `<your-key-here>`,
`[MASKED-0001]`, `changeme`, a bare UUID, a regex source. Plain hex and digit
runs are deliberately **not** dropped — under an explicit credential name they
are usually the real key.

A value caught once is remembered, so a secret first matched by a context rule
is masked later when it appears on its own.

The expanded rules include OpenRouter, Langfuse, Tavily, Firecrawl, E2B,
Tailscale, SonarQube, Harness, Fly.io, Azure DevOps and Buildkite formats.
The field, flag and signed-URL rules need a value that looks like a credential
(12 characters, a letter, and a digit, a symbol or both cases; 8 to 11 characters
need a letter, a digit, and a symbol or both cases), so `max_tokens`,
`password: string` and `token: process.env.X` stay readable. Their false-positive
measurement is in PATTERNS.md.
See [formats, research sources, limits and live test steps](PATTERNS.md).

Adding a rule is one line in one file — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Configuration

`/config` inside Claude Code, or `settings.json` under `pluginConfigs`. The
plugin key is `osm`, or `osm@inline` under `--plugin-dir`.

| Option | Default | What it does |
| --- | --- | --- |
| `entropy` | `false` | Shannon-entropy layer for tokens no pattern matches |
| `entropyThreshold` | `4` | Bits per character above which a string counts as random |
| `entropyMinLen` | `24` | Shortest string the entropy layer considers |
| `envFiles` | `.env`, `.env.local` | Files the exact-match layer reads at session start |
| `persist` | `false` | Carries the map across a resume, a fork or `/reload-plugins` |
| `retentionDays` | `120` | How long a stored **literal** secret survives |

<details>
<summary>The same thing as JSON</summary>

```json
{
  "pluginConfigs": {
    "osm": {
      "options": {
        "entropy": false,
        "entropyThreshold": 4.0,
        "entropyMinLen": 24,
        "envFiles": [".env", ".env.local"],
        "persist": false,
        "retentionDays": 120
      }
    }
  }
}
```

Defaults are declared in `.claude-plugin/plugin.json` and mirrored in
`hooks/options.ts`; a check asserts the two agree, because for a while they did
not and `persist` behaved one way in development and another once installed.

</details>

**On `entropy`:** it catches vendors with no rule — an Atlassian token, an
Azure storage key — and costs precision, since it will mask a long
random-looking path inside an ordinary URL. It runs behind
`hooks/detect/suppress.ts`, which keeps git SHAs, UUIDs, digit runs and public
object ids (Stripe `pk_`, YouTube channel ids) out of the results unless a
credential name sits immediately to their left. Turn it on when you would
rather over-mask than miss something.

## Where your secrets live

**By default, `osm` stores nothing.** The map is a `Map` in memory, for one load
of the plugin. Your real secrets stay where they already were.

```mermaid
stateDiagram-v2
    [*] --> Live: session starts
    Live: vault in memory<br/>fake ⇄ real
    Live --> Live: /clear · /compact (kept)
    Live --> Dead: reload · fork · --resume
    Dead: new empty vault<br/>old fakes no longer restore
    Dead --> Live: persist true → restores from $.store
    Dead --> [*]: persist false
```

"Old fakes no longer restore" means the model writes a stale fake into a tool
call, the hook does not recognise it, and the tool receives the fake. The
command fails against an invalid credential — safe for privacy, wrong for
usability. That is what `persist` fixes.

Three places hold a real credential. Only the first two are the plugin's.

**1. The vault, in memory.** `hooks/vault/index.ts`. Two maps. No file, no
keychain, no network, no encryption — nothing at rest to encrypt.

**2. The store, only when `persist` is on.** Plain JSON at
`~/.claude/plugins/store/osm_<key>-<hash>.json`, mode `644` in a `755`
directory; 497 bytes for two entries.

| Kind | Stored | Expires |
| --- | --- | --- |
| `env` | the fake plus a pointer to `{file, key}` | never — the source is re-read |
| `literal` | the fake **and the secret** | after `retentionDays` |

A `.env` secret is already on disk, so a pointer puts nothing new at rest. A
secret first seen in tool output exists nowhere else — restoring it later means
storing the value. That is the only kind that creates new exposure, and the
only kind `retentionDays` applies to.

> **The file is world-readable and the plugin cannot change that.** `$.fs` has
> no chmod and the engine writes mode `644`. Tighten the directories instead.

**3. The session transcript, which the engine owns.**
`~/.claude/projects/<slug>/<session-id>.jsonl`, mode `600`. Mostly fakes, since
that is what the model saw. Two record types still carry the real value, both
confirmed by grepping this project's own test transcripts:

- `attachment` / `hook_success` — a classic hook's stdout, verbatim. A
  `PreToolUse` hook that echoes what it rewrote lands the credential here. Since
  `session.append`, the model reads a fake of a hook's added context, but the
  stored payload keeps the real value.
- `queue-operation` / `enqueue` — your prompt as typed, written *before*
  `prompt.submit` runs. The model gets the fake; the disk keeps what you typed.

## Hardening on a Mac

In order of how much they buy you.

```sh
# 1. Tighten the directories — durable; the engine resets file modes, not these
chmod 700 ~/.claude ~/.claude/projects ~/.claude/plugins/store

# 2. Keep transcripts out of backups you do not control
tmutil addexclusion ~/.claude/projects

# 3. Deleting the store is safe at any time — .env entries rebuild, the rest re-mint
rm -f ~/.claude/plugins/store/osm_*.json
```

**`persist` ships off**, so nothing of the plugin's own is on disk. Turn it on
if `--resume`, a fork or `/reload-plugins` should keep old fakes working: a map
that dies with the plugin load leaves them dead. Most entries are env-backed
and store no secret, but a `literal` entry stores the value itself.

**Turn on FileVault** — it protects `~/.claude` when the Mac is off or stolen,
and does nothing while you are logged in, which is what the directory modes
above are for.

**Rotate what has already been in a transcript.** No file mode retroactively
protects a credential that sat in a `.jsonl` on a shared or backed-up disk.

## Limits and non-goals

The threat model is a careless leak, not an attacker with code execution on
your machine.

**Does not protect against**

- **A tool run with the real credential.** Restoring is the feature. If Claude
  writes a command that ships the value to a third party, it ships the real one.
- **A secret no layer recognizes.** Not in `.env`, matches no rule, entropy
  off — the model reads it.
- **Prompt injection.** `osm` masks credentials; it is not an injection defense.
- **Anything outside the configured Claude Code or Pi boundaries.** An
  extension, not a network proxy.

**Known limits**

- **The fake stays on screen.** A hook can append below an answer but not
  rewrite it, so "your key is `sk-ant-…`" shows the fake. Cosmetic — the model
  never held the real one.
- **A partial fake does not restore.** Restoration swaps a whole fake byte for
  byte; an echoed prefix stays.
- **Secret-shaped JSON property *names* are not masked.** Values only.
- **Masking cost grows with the number of known secrets** — every string is
  tested against every secret the vault holds. Fine at the usual scale; worth
  watching with `persist` on and a long retention window.
- **A classic hook downstream sees the real value**, and its stdout is written
  verbatim into the transcript.
- **A secret you type is masked for the model and still recorded** by the
  engine, before the masking hook runs.

## Failure behavior

For the Claude Code adapter, **every hook fails closed.** The engine *skips* a hook that throws or overruns
its budget and runs core in its place — for a masking hook that is worse than
not being installed, since the unmasked content goes straight through. So each
hook answers for itself. The guard covers this plugin's own work and never a
`next()` call, because charging the hooks beneath us to our budget would drop
your prompt whenever another plugin is slow. A visible refusal beats an
invisible leak.

## Tests

No Claude Code install needed:

```sh
bun run scripts/unit-check.ts    # 1248 checks on the pure logic
bun run scripts/corpus-check.ts  # our rules vs gitleaks, Nosey Parker, secretlint, betterleaks fixtures
bun run scripts/betterleaks/check.ts  # each ported rule vs its upstream tests
npx --yes --package typescript@7 tsc -p tsconfig.json
claude plugin validate .claude-plugin/plugin.json
claude plugin test .              # 18 hook tests through the real engine, no login
```

These cost real model calls:

```sh
bun run test:claude:wire         # real Anthropic HTTPS, 16 channels, osm off/on
bash scripts/local-e2e.sh        # 3 passes, 8 checks
bash scripts/scenario-e2e.sh     # 11 scenarios in parallel tmux windows, 25 checks
bash scripts/wire-e2e.sh         # what actually left the machine
bash scripts/send-e2e.sh         # what a SendMessage recipient read
# Haiku 5.5, positive/negative files, /osm-secrets and wire verification:
# see PATTERNS.md (scripts/pattern-live.mjs prepares/verifies artifacts)
```

<details>
<summary>Why network captures matter</summary>

Every unit and hook check asserts that our hook *returned* a fake. None can
show the engine *sent* one — a skipped hook fails open, and a returned `ref`
makes core serve the messages it already built. Both look fine from inside.

`bun run test:claude:wire` uses the shared TLS recorder in
`scripts/wire-proxy.py`, preserves the real provider URL, and exercises native
compaction, subagents, skills, instruction files, classic hooks, and MCP tool
metadata/results. It uses private configuration and fabricated canaries with
an osm-disabled control for each channel. See [setup, safety, and confirmed
findings](tests/wire/README.md). The three remaining leaks make this
command exit `1`; the report distinguishes leaks from incomplete tests.

The older `wire-e2e.sh` puts a recording proxy in `ANTHROPIC_BASE_URL`, plants a canary
credential, and reads the request bodies Claude Code actually sent. It asserts
three things, and the third is what makes the other two mean anything: the
canary appears in no request body, a same-shaped fake appears in one, and a
control run *without* the plugin **does** leak the canary. Without the control,
a model that never read the file scores identically to a model that read a fake.

Request bodies are recorded; headers never are, because they carry the caller's
own token.

`scenario-e2e.sh` also runs the fail cases, because a masker that breaks must
break closed: an unknown fake must not be restored, and a sabotaged `mask()`
must refuse rather than let the engine serve the real result.
`sandbox-e2e.sh` and `sandbox-scenarios.sh` run the same matrix in a disposable
Linux box against OpenRouter — 25 of 25 on both `anthropic/claude-sonnet-4.5`
and `anthropic/claude-haiku-4.5`.

</details>

## Project layout

One file per job: `hooks/events/` has one module per engine event, `vault/`
holds the two-way map and the format-preserving `garble`, `detect/` the scanner
and the rule files, `policy/` the boundary and the failure fallbacks.
[CLAUDE.md](CLAUDE.md) has the full module map and the engine facts behind each
design decision.

`types/claude-code.d.ts` is the engine's own declaration file, vendored so CI
can typecheck without a Claude Code install. Not our code.

## Contributing

New rules are the most useful contribution, and the bar is one rule, one line,
one test. [CONTRIBUTING.md](CONTRIBUTING.md) has the anatomy of a rule, the
prefix requirement, and the checklist.

**Found a way to make the plugin leak a credential?** Report it privately
through [Security Advisories](https://github.com/pratikbin/opensecretmask/security/advisories/new),
not a public issue — [SECURITY.md](SECURITY.md) says what counts. A missing
rule for a vendor is a normal issue.

[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to every space this project
uses.

## License

MIT. See [LICENSE](LICENSE).

Many detection rules are ported from
[betterleaks](https://github.com/betterleaks/betterleaks) (MIT); see
[THIRD-PARTY.md](THIRD-PARTY.md).

False-positive suppression shapes and the binary-payload skip list are adapted
from [awesome-claude-code-function-hooks](https://github.com/ray-amjad/awesome-claude-code-function-hooks)
(MIT, Copyright © 2026 Ray Amjad).