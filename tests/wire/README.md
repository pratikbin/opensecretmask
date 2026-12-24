# Claude Code live network audit

`bun run test:claude:wire` runs the installed Claude Code against the real
Anthropic endpoint through a separate TLS inspection proxy. It uses fresh
configuration directories and fabricated credentials, first without osm and
then with `--plugin-dir` pointing at this checkout.

## Run

Requires Bun, Git, Claude Code, an existing login, and mitmproxy 12.2.3:

```sh
uv tool run --python python3 --from mitmproxy==12.2.3 mitmdump --version
bun run test:claude:wire
```

For an existing proxy executable:

```sh
OSM_MITMDUMP=/absolute/path/to/mitmdump bun run test:claude:wire
```

The test makes real model calls and consumes quota or API credit. The default
model is `haiku`, and the default intercepted hostname is `api.anthropic.com`.
An inherited `ANTHROPIC_BASE_URL` is dropped, because it would carry the traffic
past the recorder. To audit a local gateway, set `OSM_WIRE_GATEWAY` to its URL.
`OSM_CLAUDE_CLI`, `OSM_CLAUDE_MODEL`, `OSM_WIRE_HOST`, and `OSM_WIRE_PORT`
(default `18790`; the next port up is used too) override those choices. Existing environment authentication
wins. Otherwise the runner reads the existing `.credentials.json` or, on macOS,
the default Claude Code credential from Keychain, and passes the access token
in a child environment. It does not write that token into the artifact tree.
An expired or nearly expired token requires a refresh through your normal
Claude Code login. `OSM_CLAUDE_CONFIG_DIR` selects a source credential directory.

```text
Claude Code + osm → loopback TLS inspection → api.anthropic.com
                            │
                            ├─ exact request bytes and SHA-256
                            ├─ decoded JSON bodies
                            └─ HTTP status and unchanged-body check
```

Only the child processes trust the temporary CA. The test does not install a
system certificate or edit your normal Claude Code configuration. The recorder
in `scripts/wire-proxy.py` does not import osm or save request headers or response
bodies. It streams responses to Claude Code without waiting for completion.

Each run leaves a private artifact directory in the OS temp directory:

```text
osm-claude-wire-…/
├── canaries.json
├── report.json
├── control/
│   ├── capture/       # raw bytes, decoded bodies, request/response metadata
│   ├── events.jsonl   # real CLI stream-json events
│   ├── config/        # isolated Claude Code configuration and transcripts
│   └── report.json
└── osm/               # same layout, osm enabled
```

The parent directory uses mode `700`; the recorder writes capture files with
mode `600`. Do not share the whole directory:
controls intentionally send the fabricated originals, transcripts can contain
originals, and the directory holds temporary CA private keys. The runner prints
verdicts and counts, not canaries or model answers. Run with `TMPDIR=/tmp` when
using a tool that deletes its own temporary directory after a command finishes.

## What counts as evidence

The runner confirms osm's presence/absence in the real CLI initialization
message and requires intercepted requests with successful provider statuses.
For each channel, the control must expose its fabricated original. The osm run
must omit that original and show a fake with the same length and character
classes. A channel missing from the control is inconclusive, not a pass.

The fixture includes a real stdio MCP server (`mcp.ts`), classic settings hooks,
a project skill, instruction files, and a custom subagent. It exercises the
built-in `/compact` command and requires an actual `compact_boundary` event.
The subagent must finish before the parent moves on. The file-copy check requires
all credential bytes restored; the report distinguishes a missing final newline
from an exact byte copy. Three harmless placeholder/reference strings must stay
unchanged on the wire.

The test avoids `--safe-mode`: in Claude Code 2.1.304 that flag also disables
instructions, skills, settings hooks and MCP servers, invalidating their controls.
Fresh config plus `--setting-sources project,local` keeps fixture paths active
without loading your installed user plugins. An empty settings-source list also
hid the fixture's project instructions and skill. Keeping those controls live
matters as much as checking the masked run.

Exit code `0` means the exercised checks passed. Exit code `1` means a leak,
functional failure, inconclusive channel, or setup failure. The JSON report
separates findings from invalid/incomplete runs. The current plugin has the
confirmed leaks below, so the live command should report failure until fixed.

## Confirmed findings, 2026-10-20

Tested Claude Code **2.1.304**, osm manifest **0.2.0**, and the real
**`claude-haiku-5-5`** model. The complete run captured **19 requests** to
`api.anthropic.com/v1/messages`: 10 control and 9 with osm. All returned HTTP 200;
all captured request bodies passed the proxy's unchanged-body check. Both runs
completed native compaction. Every one of the 16 canary channels appeared in
the control, so none of these results depends on a dormant input path.

### Five confirmed network leaks

| Channel | Requests containing the original with osm | Captured JSON field |
| --- | ---: | --- |
| `--append-system-prompt` | 7 | `system[3].text` |
| MCP tool description | 7 | `tools[4].description` |
| Nested MCP input-schema description | 7 | `tools[4].input_schema.properties.scenarios.items.properties.environment.items.properties.value.description` |
| `/compact` custom instructions | 1 | `messages[15].content[1].text` |
| Custom subagent system prompt | 2 | Child request's `system[2].text` |

The array indices describe this run, not stable provider contracts. A separate
`jq` comparison against the retained canary manifest found precisely these five
originals in the osm capture set. It found all 16 originals in the control set.

Implementation leads, not fixes made by this audit:

- `hooks/events/compact.ts` masks `e.messages` but forwards `e.instructions`
  unchanged. The instruction after `/compact` reached the summarizer as its
  original value.
- `hooks/events/agent-spawn.ts` masks the dispatched `prompt` and `description`.
  The selected custom agent's configured system prompt remained original in
  the child request. The child's file result was masked.
- `hooks/events/prompt.ts` covers named prompt channels, but the CLI's appended
  system text reached the provider unchanged in this run.
- The tool-call hook masks tool results. The MCP description and nested input
  schema are tool declarations, and the captured declarations remained original.

### Eleven channels masked in this run

User prompt, project `CLAUDE.md`, ordinary file result, exact-match `.env` value,
SessionStart additional context, UserPromptSubmit additional context,
PostToolUse additional context, nested `CLAUDE.md`, skill body, MCP tool result,
and subagent file result all sent same-shaped fakes with no original canary.
Both local file copies contained the restored originals byte for byte. The three
harmless references stayed unchanged. Neither run wrote a vault store file.

Claude Code still kept some originals in transcript metadata, including restored
Write arguments and hook/instruction data. `persist: false` disables the vault
store, not Claude Code's own session storage; network masking does not guarantee
secret-free transcripts. The report records this separately and does not score
it as a new network leak.

Private evidence for this complete run on the test machine:
`/tmp/osm-claude-wire-nEzRfd/report.json`. No canary values are committed here.
The plugin's masking behavior was not changed to obtain these results.

## Rerun, 2026-12-25

Claude Code **2.1.358** with `claude-haiku-5-5`, directly to `api.anthropic.com` and
through a local gateway. Each control sent all 16 canaries. With osm, 13 were
replaced by same-shape fakes and three still leaked on both paths: the appended
system prompt, the subagent's own system prompt, and the MCP schema. MCP
descriptions and `/compact` instructions are fixed. Files the model wrote held the
real values.

With `OTEL_LOG_USER_PROMPTS`, `OTEL_LOG_TOOL_DETAILS` and `OTEL_LOG_TOOL_CONTENT` on,
the telemetry export held real values from tool results and from `/compact`
instructions, with osm loaded. Turn those off, or treat the collector as
holding secrets.

## Limits

This covers the isolated local first-party setup above. It does not reproduce
Team/Enterprise managed-policy behavior, remote deliveries, every subagent path,
all detector formats, or fault injection. These are healthy-path leaks, not the
intentional Pi fail-open fallback. The local proxy sees decoded HTTPS requests
and forwards to the original provider hostname; no system-wide interception
or packet capture of unrelated applications takes place.
