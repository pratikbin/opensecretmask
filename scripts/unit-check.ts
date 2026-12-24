// Unit checks for the pure logic, runnable without Claude Code:
//
//   bun run scripts/unit-check.ts
//
// The hook-level checks live in tests/register.test.ts, run by
// `claude plugin test .`. This file covers the detector, the vault, the .env
// parser, the persistence split and the budget.

const R = new URL("../hooks", import.meta.url).pathname;
const { Vault } = await import(`${R}/vault/index.ts`);
const { scan, RULES, gatesIn, SIGNATURES } = await import(`${R}/detect/index.ts`);
const { garble } = await import(`${R}/vault/garble.ts`);
const { literalPrefix, fixedHead } = await import(`${R}/detect/prefix.ts`);
const { parseEnv, parseValue, looksLikeSecret } = await import(`${R}/env.ts`);
const { isModelFacing, RESERVED } = await import(`${R}/policy/model-facing.ts`);
const { denyRules } = await import(`${R}/detect/rules/deny.ts`);
const { isPlaceholder, denialOf } = await import(`${R}/detect/suppress.ts`);
const { inbound, outbound } = await import(`${R}/policy/boundary.ts`);
const { isOpaque } = await import(`${R}/vault/walk.ts`);
const { save, resetKnownStore } = await import(`${R}/vault/persist.ts`);
const { readOptions } = await import(`${R}/options.ts`);
const { guard } = await import(`${R}/policy/budget.ts`);
const { maskBlocks, withhold, WITHHELD } = await import(`${R}/events/append.ts`);

let pass = 0,
  fail = 0;
const ok = (n: string, c: boolean) => {
  c ? pass++ : fail++;
  console.log(`${c ? "PASS" : "FAIL"}  ${n}`);
};

/** A string the rules must mask, and a look-alike they must leave alone. */
const hit = (label: string, text: string) => ok(label, new Vault().mask(text) !== text);
const keep = (label: string, text: string) => ok(`keeps ${label}`, new Vault().mask(text) === text);

const KEY = "sk-ant-api03-" + "A".repeat(40);
console.log(`rules: ${RULES.length}\n`);

// F1 Agent.prompt keeps its fake
{
  const v = new Vault();
  const fake = v.maskOf(KEY);
  const agent: any = inbound(v, { tool: "Agent", prompt: `use ${fake}`, description: fake } as any);
  ok("F1 Agent.prompt keeps the fake", !agent.prompt.includes(KEY) && agent.prompt.includes(fake));
  const ask: any = inbound(v, { tool: "AskUserQuestion", questions: [{ q: fake }] } as any);
  ok("F1 AskUserQuestion keeps the fake", ask.questions[0].q === fake);
  const bash: any = inbound(v, { tool: "Bash", command: `curl -H "k: ${fake}"` } as any);
  ok("F1 Bash.command still restored", bash.command.includes(KEY));
  ok("F1 agentId is reserved", RESERVED.has("agentId"));
  ok(
    "F1 keep-fakes table",
    isModelFacing("Agent", "prompt") &&
      isModelFacing("AskUserQuestion", "questions") &&
      !isModelFacing("Bash", "command"),
  );
}

// F3 tool-result context masked
{
  const v = new Vault();
  const up: any = outbound(v, { result: {}, text: "", context: [`leaked ${KEY}`], ref: 7 } as any);
  ok("F3 result.context masked", !up.context[0].includes(KEY));
  ok("F3 ref dropped on rewrite", up.ref === undefined);
}

// F6 remember-once
{
  const v = new Vault();
  const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
  v.mask(`aws_secret_access_key = "${secret}"`);
  ok("F6 bare value masked later", !v.mask(`value is ${secret}`).includes(secret));
}

// F7 whole PEM block
{
  const pem = `-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx7Vv9mQKcE2pL0bTn5sYhQwR3kZdFgH8jN1cPqSvUwXyZaBc\n-----END RSA PRIVATE KEY-----`;
  ok(
    "F7 PEM body masked",
    !new Vault().mask(pem).includes("MIIEowIBAAKCAQEAx7Vv9mQKcE2pL0bTn5sYhQwR3kZdFgH8"),
  );
}

// F8 .env comments
{
  ok(
    "F8 unquoted comment stripped",
    parseValue("hunter2-correct-horse # prod") === "hunter2-correct-horse",
  );
  ok("F8 quoted + comment", parseValue('"abc123def456" # staging') === "abc123def456");
  ok("F8 plain value intact", parseValue("justthevalue") === "justthevalue");
  const m = parseEnv('A=1 # x\n# comment\nB="two" # y\n');
  ok("F8 parseEnv", m.get("A") === "1" && m.get("B") === "two");
}

// F9 binary payloads skipped
{
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQ==";
  const v = new Vault({ entropy: true, entropyThreshold: 4.0, entropyMinLen: 24 });
  const big = png.replace(/=+$/, "").repeat(60) + "=="; // >4KiB, padding only at the end
  const out: any = v.maskDeep({ type: "image", source: { data: big } });
  ok("F9 large base64 payload preserved", out.source.data === big);
  ok("F9 isOpaque(short base64) is false", !isOpaque(png));
  // The regression: skipping by key name skipped the whole subtree.
  const nested: any = v.maskDeep({ data: { apiKey: KEY }, payload: { token: KEY } });
  ok("F9 secret under `data` IS masked", nested.data.apiKey !== KEY);
  ok("F9 secret under `payload` IS masked", nested.payload.token !== KEY);
  const back: any = v.unmaskDeep({ data: { cmd: v.maskOf(KEY) } });
  ok("F9 fake under `data` restores", back.data.cmd === KEY);
}

// suppression: no FP on git SHA / UUID / Stripe public id
{
  const cfg = { entropy: true, entropyThreshold: 3.5, entropyMinLen: 24 };
  const sha = "a".repeat(4) + "9f2c1e7b3d5a8c04e6f1b2d39c7e5a10";
  const txt = `commit ${sha} price_1MqLyJ2eZvKYlo2C price_abc uuid 550e8400-e29b-41d4-a716-446655440000`;
  const v = new Vault(cfg);
  ok("SUP git SHA not masked", v.mask(txt).includes(sha));
  ok("SUP stripe public id kept", v.mask(txt).includes("price_1MqLyJ2eZvKYlo2C"));
  ok("SUP uuid kept", v.mask(txt).includes("550e8400-e29b-41d4-a716-446655440000"));
  // but a named key still wins
  const v2 = new Vault(cfg);
  const named = `api_key = ${sha}`;
  ok("SUP named key still masked", !v2.mask(named).includes(sha));
  // The general "a credential name sits to the left" rule outranks the list.
  const v3 = new Vault(cfg);
  const prefixed = "pi_9fX2qLmZ4vT7bN1cQ8wE3rY6uI0oP5aS";
  ok("SUP bare public prefix kept", v3.mask(`id ${prefixed}`).includes(prefixed));
  ok(
    "SUP named public prefix masked",
    !new Vault(cfg).mask(`secret_key = ${prefixed}`).includes(prefixed),
  );
  ok(
    "SUP pk_ stays public even when named",
    new Vault(cfg)
      .mask("secret_key = pk_live_9fX2qLmZ4vT7bN1cQ8wE3rY6")
      .includes("pk_live_9fX2qLmZ4vT7bN1cQ8wE3rY6"),
  );
}

// walk depth bound
{
  let deep: any = KEY;
  for (let i = 0; i < 40; i++) deep = { n: deep };
  const v = new Vault();
  ok("WALK deep object does not blow the stack", typeof v.maskDeep(deep) === "object");
}

// OPT the module's fallbacks must be the manifest's declared defaults. The
// engine fills a declared option before register() sees it, so these only fire
// where the manifest does not reach — a --plugin-dir run, this harness. When
// the two disagreed, every hook test ran a configuration nobody ships.
{
  const manifest = await Bun.file(
    new URL("../.claude-plugin/plugin.json", import.meta.url).pathname,
  ).json();
  const declared: Record<string, unknown> = {};
  for (const [name, spec] of Object.entries<any>(manifest.userConfig ?? {}))
    declared[name] = spec.default;
  const fallback: any = readOptions({} as any);
  ok("OPT persist is off without a manifest", fallback.persist === false);
  ok("OPT persist matches what the manifest declares", declared.persist === fallback.persist);
  ok("OPT retentionDays matches the manifest", declared.retentionDays === fallback.retentionDays);
  ok("OPT entropy matches the manifest", declared.entropy === fallback.detect.entropy);
  ok(
    "OPT entropyThreshold matches the manifest",
    declared.entropyThreshold === fallback.detect.entropyThreshold,
  );
  ok(
    "OPT entropyMinLen matches the manifest",
    declared.entropyMinLen === fallback.detect.entropyMinLen,
  );
  ok(
    "OPT envFiles matches the manifest",
    JSON.stringify(declared.envFiles) === JSON.stringify(fallback.envFiles),
  );
  // An explicit false must still turn it off, in either spelling.
  ok("OPT persist true is honoured", readOptions({ persist: true } as any).persist === true);
  ok("OPT persist false is honoured", readOptions({ persist: false } as any).persist === false);
  ok('OPT persist "false" is honoured', readOptions({ persist: "false" } as any).persist === false);
}


// budget: a hook that cannot mask denies instead of being skipped
{
  ok(
    "B sync throw falls back",
    guard(
      () => {
        throw new Error("x");
      },
      () => "DENIED",
    ) === "DENIED",
  );
  ok(
    "B sync ok wins",
    guard(
      () => "OK",
      () => "DENIED",
    ) === "OK",
  );
}

// rules recovered from the Go proxy's detector, plus the PGP header it caught
// and the plugin did not
{
  hit(
    "PX PGP block",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGXyz1kBCADP3n2VqK8\n-----END PGP PRIVATE KEY BLOCK-----",
  );
  hit("PX Terraform Cloud", "AbCdEf12345678.atlasv1." + "z".repeat(70));
  hit("PX Sentry DSN", "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/678901");
  hit("PX Atlassian token", "ATATT3xFfGF0" + "a".repeat(185));
  hit("PX Notion legacy secret", "secret_" + "a".repeat(43));
  hit("PX Bearer header", "Authorization: Bearer abcdef1234567890ABCDEFghijkl");
  // The scan gate is case-sensitive, so a case-insensitive rule must not be
  // gated on its prefix. A lowercase header once went through unmasked.
  hit("PX Bearer header, lowercase", "authorization: bearer abcdef1234567890ABCDEFghijkl");
  hit("PX Bearer header, mixed case", "AUTHORIZATION: BEARER abcdef1234567890ABCDEFghijkl");
  hit("PX connection string, uppercase scheme", "POSTGRES://admin:hunter2horsebattery@db:5432/app");
  hit("PX access_token in URL", "https://api.example.com/v1/x?access_token=abcdef1234567890ABCDEF");
  hit("PX Twilio account SID", "ACa1b2c3d4e5f60718293a4b5c6d7e8f90");
  // The DSN keeps its shape: only the key half is masked.
  const dsn = new Vault().mask(
    "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/678901",
  );
  ok("PX Sentry DSN keeps the host", dsn.includes("@o12345.ingest.sentry.io/678901"));
  // And the new rules do not fire on ordinary text.
  keep("a bare Authorization line", "Authorization: Bearer");
  keep("a sentry issue URL", "https://sentry.io/organizations/acme/issues/12345");
  keep("an ordinary query string", "https://example.com/docs?page=2&sort=name");
}

// FP the classes the session store showed masked and should not have been
{
  const PW = String.fromCharCode(80, 65, 83, 83, 87, 79, 82, 68);
  keep("a connection-string placeholder", `postgres://user:${PW}@db:5432/app`);
  keep("an env var reference", "DATABASE_PASSWORD=${DB_PASSWORD}");
  keep("a shell var reference", 'API_KEY="$ANTHROPIC_API_KEY"');
  keep("a windows var reference", "API_TOKEN=%API_TOKEN%");
  keep("an angle-bracket placeholder", "API_KEY=<your-api-key-here>");
  keep("a bracketed placeholder", "API_TOKEN=[MASKED-0001]");
  keep("a documentation word", "SECRET_KEY=changeme");
  keep("a uuid under a credential name", "SESSION_TOKEN=550e8400-e29b-41d4-a716-446655440000");
  keep(
    "a rule regex read out of this repo",
    String.raw`/\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:]{1,80}:([^\s/@]{3,200})@/gi`,
  );
  keep("a truncated key from documentation", "sk-ant-api03-Zx8Q2mLp");
  keep("a truncated openai key", "sk-proj-Zx8Q2mLp");
  keep("an ssn inside a longer run", "build 1234-56-78901");
  // `\S{8,}` does not stop at whitespace that is not there: a second
  // NAME=value glued straight onto the first reads as one token, and the
  // session store held exactly this — a captured value that was itself
  // `ARTIFACT_TOKEN=oss://bucket/path`, which `Secret reference` alone cannot
  // deny because that rule requires the whole value to be a bare locator.
  keep(
    "a second assignment glued to the first",
    "CONFIG_API_KEY=ARTIFACT_TOKEN=oss://my-bucket/path/to/object",
  );

  // And the real things the same rules exist for still go.
  hit("FP a full anthropic key", KEY);
  hit("FP a hex value under a credential name", `SERVICE_API_KEY=${"a1b2c3d4".repeat(4)}`);
  hit("FP a password in a connection string", "postgres://user:hunter2horsebattery@db:5432/app");
  hit("FP a bare ssn", "ssn 123-45-6789");

  // The capture must stop at the value, not run into the quote that follows.
  const v = new Vault();
  const masked = v.mask(`SERVICE_API_KEY="${"a1b2c3d4".repeat(4)}",`);
  ok(
    "FP capture keeps the surrounding syntax",
    masked.endsWith('",') && !masked.includes("a1b2c3d4"),
  );
}

// EM an empty secret must never enter the map: mask() splits on it, so one
// such entry rebuilds every string around the fake, character by character.
{
  const v = new Vault();
  v.adopt("sk-ant-api03-zzzz", "");
  ok("EM empty secret is refused", v.size === 0);
  ok("EM text survives an attempted empty adopt", v.mask("hello world") === "hello world");
  v.adopt("", KEY);
  ok("EM empty fake is refused", v.size === 0);

  // maskOf is public and mints on the spot, so it is a door of its own.
  const m = new Vault();
  ok("EM maskOf returns an empty secret unchanged", m.maskOf("") === "");
  ok("EM maskOf refuses a secret under the minimum", m.maskOf("short") === "short");
  ok("EM neither entered the map", m.size === 0);
  ok("EM text survives an attempted empty maskOf", m.mask("abc") === "abc");

  // The trivial cases, so nobody has to re-derive that they are safe.
  const t = new Vault();
  t.register("");
  ok("EM register refuses an empty secret", t.size === 0);
  ok("EM masking an empty string is an empty string", t.mask("") === "");
  ok("EM unmasking an empty string is an empty string", t.unmask("") === "");
  ok(
    "EM an empty string inside a tree is untouched",
    JSON.stringify(t.maskDeep({ a: "", b: [""] })) === '{"a":"","b":[""]}',
  );
}

// DY the deny rules: declared beside the rules they answer, same as a rule.
{
  ok(
    "DY every deny rule carries a reason",
    denyRules.every((d: any) => d.why.length > 0),
  );
  // `test()` on a global regex carries lastIndex between calls and starts
  // skipping matches, which would let a placeholder through every other time.
  ok(
    "DY no deny rule is global",
    denyRules.every((d: any) => !d.re.flags.includes("g")),
  );
  ok("DY a deny rule names itself", denialOf("${DB_PASSWORD}")?.name === "Variable reference");
  ok(
    "DY a uuid is denied as an identifier",
    denialOf("550e8400-e29b-41d4-a716-446655440000")?.name === "UUID",
  );
  ok(
    "DY a secret reference is denied as a locator",
    denialOf("op://my-vault/db/password")?.name === "Secret reference",
  );
  ok(
    "DY a plain url under a credential name is denied",
    denialOf("https://example.com/a/b")?.name === "Secret reference",
  );
  // A DSN carrying its password inline is NOT a locator. `Connection String
  // Password` masks that group by itself, and denying the whole value here
  // would put the password back in the clear.
  ok(
    "DY a dsn with inline credentials is not denied",
    denialOf("postgres://user:Xk29fmQpLz@host/db") === undefined,
  );
  ok("DY a real value is denied by nothing", denialOf("hunter2-correct-horse") === undefined);
  ok("DY hex under a name is still a candidate", !isPlaceholder("a1b2c3d4".repeat(4)));
  ok(
    "DY a glued second assignment is denied as chained",
    denialOf("ARTIFACT_TOKEN=oss://my-bucket/path")?.name === "Chained assignment",
  );
  // The value must actually be credential-named, or a base64 secret that
  // happens to contain '_' or '-' before its own '=' padding would be denied.
  ok(
    'DY a value merely containing "=" is not denied as chained',
    denialOf("QWxhZGRpbi1vcGVuX3Nlc2FtZQ==") === undefined,
  );
}

// round trip still works
{
  const v = new Vault();
  const body = `export ANTHROPIC_API_KEY=${KEY}\ncurl -H "x-api-key: ${KEY}"`;
  const m = v.mask(body);
  ok("RT secret gone", !m.includes(KEY));
  ok("RT prefix kept", m.includes("sk-ant-"));
  ok("RT round trip", v.unmask(m) === body);
  ok("RT idempotent", v.mask(m) === m);
}


// The seven verified review findings, each locked to the behaviour that failed.
{
  // FX retention applies to the durable state, not only to what load() returns.
  const old = { kind: "literal", fake: "f", secret: "S".repeat(20), at: 0 };
  let disk: any = { version: 1, entries: [old] };
  const port = {
    get: async () => ({ value: disk, version: 1 }),
    set: async (_k: string, v: any) => {
      disk = v;
      return true;
    },
    readFile: async () => "",
  };
  resetKnownStore();
  await save(port, [], 30);
  ok("FX save drops an expired literal from the store", disk.entries.length === 0);

  resetKnownStore();
  disk = { version: 1, entries: [{ ...old, at: Date.now() }] };
  await save(port, [], 30);
  ok("FX save keeps a literal inside the window", disk.entries.length === 1);

  // FX a failed write must report it, so the caller does not mark it saved.
  const dead = {
    get: async () => ({ value: { version: 1, entries: [] }, version: 1 }),
    set: async () => {
      throw new Error("full");
    },
    readFile: async () => "",
  };
  resetKnownStore();
  ok("FX save reports a failed write", (await save(dead as any, [], 120)) === false);
  resetKnownStore();
  ok("FX save reports a successful write", (await save(port, [], 120)) === true);
}

{
  // FX a fake that contains another registered secret must still round-trip.
  // garble copies a rule's literal prefix, so a registered prefix is inside
  // every fake of that vendor — the deterministic form of the cascade.
  const v = new Vault();
  const prefix = "sk-proj-x";
  const key = prefix + "B".repeat(40);
  v.register(key);
  v.register(prefix);
  const text = `token=${key} and bare=${prefix}`;
  const masked = v.mask(text);
  ok(
    "FX cascading replacement does not corrupt a fake",
    !masked.includes(key) && v.unmask(masked) === text,
  );
}

{
  // FX an opaque payload no longer skips the exact-match pass.
  const v = new Vault();
  const key = "sk-ant-api03-" + "C".repeat(40);
  v.register(key);
  const blob = "Q".repeat(5000) + key + "Z".repeat(500);
  ok("FX a registered secret is masked inside an opaque string", !v.mask(blob).includes(key));
  ok("FX an opaque string is still not scanned", isOpaque("Q".repeat(5000)));
}

{
  // FX a subagent's report is read by the parent's model.
  ok("FX SubagentHandback keeps its fakes", isModelFacing("SubagentHandback", "message"));
  ok(
    "FX SendMessage keeps its fakes",
    isModelFacing("SendMessage", "message") && !isModelFacing("SendMessage", "to"),
  );
}

{
  // AP every row a conversation keeps, masked before it is stored and sent.
  const v = new Vault();
  const sameShape = (s: string) => s.startsWith("sk-ant-") && s.length === KEY.length && s !== KEY;
  const [t]: any = maskBlocks([{ type: "text", text: KEY }], v, "append:attachment");
  ok("AP text block masked to a same-shaped fake", sameShape(t.text));
  const [r]: any = maskBlocks(
    [{ type: "tool_result", tool_use_id: "x", content: `out ${KEY}` }],
    v,
    "append:tool-result",
  );
  ok("AP tool_result string masked", !r.content.includes(KEY) && r.tool_use_id === "x");
  const image = { type: "image", source: { type: "base64", media_type: "image/png", data: KEY } };
  const [ra]: any = maskBlocks(
    [{ type: "tool_result", tool_use_id: "y", content: [{ type: "text", text: KEY }, image] }],
    v,
    "w",
  );
  ok("AP tool_result array: text masked", !ra.content[0].text.includes(KEY));
  ok("AP tool_result array: media block is the same object", ra.content[1] === image);
  const use = { type: "tool_use", id: "u", name: "Bash", input: { command: KEY } };
  ok("AP tool_use left as it arrived", maskBlocks([use], v, "w")[0] === use);
  const clean = [{ type: "text", text: "nothing here" }];
  ok("AP unchanged row is the same array", maskBlocks(clean, v, "w") === clean);
  const size = v.size;
  const faked = [{ type: "text", text: `again ${t.text}` }];
  ok("AP a fake is not minted again", maskBlocks(faked, v, "w") === faked && v.size === size);
  const held: any = withhold([
    { type: "text", text: KEY },
    { type: "tool_result", tool_use_id: "z", content: KEY },
    image,
  ]);
  ok(
    "AP withhold replaces text and tool_result",
    held[0].text === WITHHELD && held[1].content === WITHHELD && held[1].tool_use_id === "z",
  );
  ok("AP withhold keeps media", held[2] === image);
  ok("AP withhold is total", withhold(undefined).length === 0 && withhold([null, 5]).length === 2);
}

{
  // GATE every rule prefix must be seen wherever it occurs. A plain alternation
  // let `https://` consume the start of every webhook URL and `xox` the start
  // of `xoxe-`, and four rules never ran.
  const gates = [
    ...new Set(
      RULES.filter((r: any) => !r.re.flags.includes("i"))
        .map((r: any) => literalPrefix(r.re.source))
        .filter(Boolean),
    ),
  ] as string[];
  const hidden = gates.filter((g) => !gatesIn(`see ${g}tail`).has(g));
  ok(`GATE every one of ${gates.length} gates is found in text`, hidden.length === 0);
  ok(
    "GATE a shorter gate is found inside a longer one",
    gatesIn("xoxe-1-").has("xox") && gatesIn("xoxe-1-").has("xoxe-"),
  );
}

{
  // RD rules ported from claude-code-redact, fixtures generated so no whole
  // credential sits in this file.
  let seed = 7;
  const rnd = (n: number, abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") =>
    Array.from(
      { length: n },
      () => abc[(seed = (seed * 1103515245 + 12345) % 2 ** 31) % abc.length],
    ).join("");
  const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const hook = `hooks.slack.com/services/T${rnd(8, UP)}/B${rnd(8, UP)}/${rnd(24)}`;
  hit("RD Slack webhook URL", `SLACK_WEBHOOK_URL=https://${hook}`);
  hit("RD Slack webhook without a scheme", `post to ${hook} now`);
  hit("RD Slack workflow webhook", `https://hooks.slack.com/workflows/T${rnd(8, UP)}/${rnd(40)}`);
  const sv = new Vault();
  ok(
    "RD Slack webhook fake keeps the host",
    sv.mask(`url ${hook}`).includes("url hooks.slack.com/"),
  );
  hit("RD Slack config refresh token", `t=xoxe-1-${rnd(48)}`);
  hit("RD Slack config access token", `t=xoxe.xoxp-1-${rnd(48)}`);
  hit(
    "RD Discord webhook URL",
    `https://discord.com/api/webhooks/${rnd(18, "0123456789")}/${rnd(68)}`,
  );
  hit("RD AWS ABIA key id", `id ABIA${rnd(16, UP)}`);
  hit("RD AWS ACCA key id", `id ACCA${rnd(16, UP)}`);
  hit("RD DSN with an empty user", `cache: redis://:${rnd(14)}@cache.internal:6379/0`);
  hit("RD Authorization Basic", `curl -H "Authorization: Basic ${rnd(24, B64)}" https://api.test`);
  hit("RD Authorization Token as JSON", `{"Authorization": "Token ${rnd(32)}"}`);
  hit(
    "RD Azure AccountKey",
    `DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=${rnd(86, B64)}==;EndpointSuffix=core.windows.net`,
  );
  hit("RD Azure storage key by name", `AZURE_STORAGE_KEY="${rnd(86, B64)}=="`);
  hit("RD OpenAI legacy 48", `old key sk-${rnd(48)} revoked`);
  keep("an OpenAI-shaped filler", `sk-${"a".repeat(48)}`);
  const lines = (n: number) => Array.from({ length: n }, () => rnd(64, B64)).join("\n");
  hit(
    "RD truncated private key",
    `$ head -4 id_rsa\n-----BEGIN RSA PRIVATE KEY-----\n${lines(3)}\n$ `,
  );
  hit(
    "RD truncated private key in JSON",
    `{"private_key": "-----BEGIN PRIVATE KEY-----\\n${lines(3).split("\n").join("\\n")}`,
  );
  const once = (text: string) => {
    const v = new Vault();
    v.mask(text);
    return v.ledger().length;
  };
  ok(
    "RD a whole key block is one secret, not two",
    once(`-----BEGIN RSA PRIVATE KEY-----\n${lines(5)}\n-----END RSA PRIVATE KEY-----`) === 1,
  );
  hit(
    "RD a PGP keyring past 20 000 characters",
    `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${lines(400)}\n=${rnd(4, B64)}\n-----END PGP PRIVATE KEY BLOCK-----`,
  );
  ok(
    "RD a whole PGP block with its checksum line is one secret",
    once(
      `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${lines(5)}\n=${rnd(4, B64)}\n-----END PGP PRIVATE KEY BLOCK-----`,
    ) === 1,
  );
}

{
  // CR findings from the branch review: each fixture failed before its fix.
  let seed = 11;
  const rnd = (n: number, abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") =>
    Array.from(
      { length: n },
      () => abc[(seed = (seed * 1103515245 + 12345) % 2 ** 31) % abc.length],
    ).join("");
  const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const fakeOf = (value: string) => new Vault().mask(`x ${value} y`).slice(2, -2);

  const svc = `hooks.slack.com/services/T${rnd(10, UP)}/B${rnd(10, UP)}/${rnd(24)}`;
  ok("CR Slack fake keeps services/", fakeOf(svc).startsWith("hooks.slack.com/services/"));
  const wf = `hooks.slack.com/workflows/T${rnd(10, UP)}/A${rnd(10, UP)}/${rnd(18, "0123456789")}/${rnd(24)}`;
  ok(
    "CR long Slack workflow URL masked whole",
    fakeOf(wf) !== wf && !fakeOf(wf).endsWith(wf.slice(-24)),
  );
  const trig = `hooks.slack.com/triggers/T${rnd(10, UP)}/${rnd(13, "0123456789")}/${rnd(32, "0123456789abcdef")}`;
  ok("CR Slack trigger URL masked", fakeOf(trig) !== trig);

  keep("a 48-character id after risk-", `risk-${rnd(48)}`);
  hit("CR OpenAI 48 still caught after a space", `key sk-${rnd(48)}`);

  const azdo = `${rnd(75)}AZDO${rnd(5)}`;
  const af = fakeOf(azdo);
  ok(
    "CR Azure DevOps fake keeps AZDO in place",
    af !== azdo && af.indexOf("AZDO") === 75 && af.length === azdo.length,
  );

  ok("CR Tavily fake keeps dev-", fakeOf(`tvly-dev-${rnd(32)}`).startsWith("tvly-dev-"));
  ok(
    "CR GitLab runner fake keeps t1_",
    fakeOf(`glrt-t1_${rnd(30)}.${rnd(9, "abcdefghijklmnopqrstuvwxyz0123456789")}`).startsWith(
      "glrt-t1_",
    ),
  );

  {
    const body = (n: number) =>
      rnd(n, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    const key = (b: string) => `-----BEGIN PRIVATE KEY-----\n${b}\n-----END PRIVATE KEY-----`;
    const bodies = [body(120), body(120)];
    const two = new Vault().mask(bodies.map((b) => key(b)).join("\n"));
    ok(
      "CR two adjacent private keys are both masked",
      bodies.every((b) => !two.includes(b)),
    );
    const start = performance.now();
    scan("-----BEGIN PRIVATE KEY-----\n".repeat(100_000));
    ok("CR 100k unclosed key headers scan in under 2 s", performance.now() - start < 2000);
  }
  hit(
    "CR GitLab runner with an unlisted discriminator (t4_)",
    `glrt-t4_${rnd(30)}.${rnd(9, "abcdefghijklmnopqrstuvwxyz0123456789")}`,
  );
  ok(
    "CR garble keeps AZDO only at its offset",
    !garble("a".repeat(10) + "AZDO" + "a".repeat(70), 0, SIGNATURES).includes("AZDO"),
  );
  hit("CR GitLab PAT before .Word", `token glpat-${rnd(20)}.Done`);
  hit("CR Bearer on the next line", `Authorization:\n  Bearer ${rnd(32)}`);
}

{
  // HD a fake keeps the whole fixed head its rule pins (ghp_, not gh), never
  // a character of the random body. Values are built from parts here.
  const ALN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const rnd = (n: number, abc = ALN) =>
    Array.from({ length: n }, () => abc[Math.floor(Math.random() * abc.length)]).join("");
  const common = (a: string, b: string) => {
    let n = 0;
    while (n < a.length && a[n] === b[n]) n++;
    return n;
  };
  const kept = (label: string, real: string, head: string) => {
    const fake = new Vault().maskOf(real);
    ok(
      `HD ${label} fake keeps ${head.length} head chars, differs, same length`,
      fake.startsWith(head) && fake !== real && fake.length === real.length,
    );
  };
  for (const l of "pousr") kept(`GitHub gh${l}_`, "gh" + l + "_" + rnd(36), "gh" + l + "_");
  for (const p of ["AKIA", "A3T", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA", "ABIA", "ACCA"])
    kept(`AWS ${p}`, p + rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"), p);
  for (const k of ["sk", "rk"])
    for (const m of ["live", "test"]) kept(`Stripe ${k}_${m}_`, `${k}_${m}_` + rnd(24), `${k}_${m}_`);
  for (const t of "bp") kept(`Slack xox${t}-`, `xox${t}-` + rnd(24, "0123456789abcdef"), `xox${t}-`);
  kept("JWT ey", "eyJ" + rnd(20) + "." + rnd(30) + "." + rnd(20), "ey");
  kept("Anthropic sk-ant-", "sk-ant-api03-" + rnd(80), "sk-ant-");
  const { literalPrefixLen } = await import(`${R}/detect/index.ts`);
  ok("HD ghp_ head is exactly 4", literalPrefixLen("ghp_" + rnd(36)) === 4);
  ok("HD sk_live_ head is exactly 8", literalPrefixLen("sk_live_" + rnd(24)) === 8);
  ok("HD a lone [MN] class is not a head", literalPrefixLen("M" + rnd(30)) === 0);
  let worst = 0;
  for (let i = 0; i < 50; i++) {
    const real = "ghp_" + rnd(36);
    worst = Math.max(worst, common(real, new Vault().maskOf(real)));
  }
  ok(`HD no body leak: 50 fakes share at most 7 leading chars with the real value (worst ${worst})`, worst >= 4 && worst <= 7);

  const { patternFixtures } = await import("./pattern-fixtures");
  for (const c of patternFixtures()) {
    const fake = new Vault().maskOf(c.value);
    const n = literalPrefixLen(c.value);
    ok(
      `HD fixture ${c.name} keeps its ${n}-char head`,
      n >= (c.prefix?.length ?? 0) && fake.startsWith(c.value.slice(0, n)) && fake !== c.value && fake.length === c.value.length,
    );
  }
}

{
  // PEM markers stay verbatim and only the key material changes, in a file and in a JSON string.
  const lines = Array.from({ length: 6 }, () => "MIIE" + Math.random().toString(36).slice(2).repeat(8).slice(0, 60));
  const pem = "-----BEGIN RSA PRIVATE KEY-----\n" + lines.join("\n") + "\n-----END RSA PRIVATE KEY-----";
  const v = new Vault();
  const out = v.mask("before\n" + pem + "\nafter");
  ok(
    "PM marker lines kept, body changed",
    out.includes("-----BEGIN RSA PRIVATE KEY-----\n") &&
      out.includes("\n-----END RSA PRIVATE KEY-----") &&
      lines.every((l) => !out.includes(l)),
  );
  ok("PM round trip", v.unmask(out) === "before\n" + pem + "\nafter");

  const json = JSON.stringify({ type: "service_account", private_key: pem + "\n", client_email: "svc@example.org" });
  const v2 = new Vault();
  const masked = v2.mask(json);
  let parsed: any = null;
  try {
    parsed = JSON.parse(masked);
  } catch {}
  ok("PM masked service-account JSON still parses", parsed !== null && parsed.client_email === "svc@example.org");
  ok(
    "PM JSON key keeps markers, changes body",
    parsed !== null &&
      parsed.private_key.startsWith("-----BEGIN RSA PRIVATE KEY-----\n") &&
      parsed.private_key.endsWith("\n-----END RSA PRIVATE KEY-----\n") &&
      parsed.private_key !== pem + "\n",
  );
  ok("PM JSON round trip restores the original bytes", v2.unmask(masked) === json);
  ok("PM garble copies \\n \\r \\t whole", garble("1\\n2\\r3\\t4".repeat(5), 0).replace(/\d/g, "0") === "0\\n0\\r0\\t0".repeat(5));
}

{
  // HX a hex secret gets a hex fake; position classes stay as they were.
  const hex = (n: number, abc: string) => Array.from({ length: n }, () => abc[Math.floor(Math.random() * abc.length)]).join("");
  const eth = "0x" + hex(64, "0123456789abcdef");
  ok("HX 0x + 64 hex stays hex", /^0x[0-9a-f]{64}$/.test(garble(eth, 2)));
  const key40 = hex(40, "0123456789abcdef");
  const fake40 = garble(key40, 0);
  ok("HX 40-hex key stays lower hex, digits stay digits", /^[0-9a-f]{40}$/.test(fake40) && [...key40].every((c, i) => /\d/.test(c) === /\d/.test(fake40[i]!)));
  ok("HX upper-case hex stays A-F", /^[0-9A-F]{40}$/.test(garble(key40.toUpperCase(), 0)));
  ok("HX a hex UUID body keeps its dashes", /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(garble("a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6", 0)));
  ok("HX a non-hex letter keeps the full alphabet", /[g-z]/.test(garble("z".repeat(40), 0)));
  ok("HX mixed-case hex stays hex, case by position", /^(?:[a-f][A-F]){20}$/.test(garble("aB".repeat(20), 0)));
  ok("HX a marker inside another secret is not kept", !garble("q".repeat(8) + "-----BEGIN ABCDEFGHIJKL-----", 0).includes("ABCDEFGHIJKL"));
}

{
  // SQ a short literal prefix must not start in the middle of a base64 run (a PNG or JPEG body).
  const ALN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const rnd = (n: number) => Array.from({ length: n }, () => ALN[Math.floor(Math.random() * ALN.length)]).join("");
  for (const [name, value] of [
    ["Square", "EAAA" + rnd(30)],
    ["AWS", "AKIA" + "ABCDEFGHIJKLMNOP"],
    ["Google API", "AIza" + rnd(35)],
    ["Alibaba", "LTAI" + rnd(20)],
    ["Bedrock", "ABSK" + rnd(110)],
    ["Artifactory", "AKCp" + rnd(69)],
  ] as const) {
    keep(`${name} inside a base64 run`, "iVBORw0KGgo" + value);
    hit(`${name} after a space`, "token " + value);
    hit(`${name} directly after a slash`, "/" + value);
    hit(`${name} directly after a plus`, "+" + value);
  }
}

// Expanded vendor rules share fixtures with the live runner.
{
  // CTX the rules that read a secret-named field, flag, header or URL parameter,
  // and the vendor formats added beside them. Every value is generated here.
  let seed = 41;
  const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const rnd = (n: number, abc = ALNUM) =>
    Array.from({ length: n }, () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0), abc[seed % abc.length])).join("");
  const secret = (n = 24) => rnd(n - 3) + "aZ9";
  const word = "PASS" + "WORD";
  const hex = (n: number) => rnd(n, "0123456789abcdef");
  const finds = (t: string) => scan(t).map((f: any) => f.value);
  const found = (label: string, text: (v: string) => string, n = 24) => {
    const v = secret(n);
    ok("CTX " + label, finds(text(v)).includes(v));
  };
  const kept = (label: string, text: string) => ok("CTX keeps " + label, scan(text).length === 0);
  const D = "$" + "{";

  found("JSON password", (v) => '{"password": "' + v + '"}');
  found("escaped JSON password", (v) => '{\\"password\\": \\"' + v + '\\"}');
  found("JSON env-style name", (v) => '{"STRIPE_API_KEY": "' + v + '"}');
  found("dict apiKey", (v) => "{'apiKey': '" + v + "'}");
  found("code client_secret", (v) => 'client_secret = "' + v + '"');
  found("Go Password :=", (v) => 'Password := "' + v + '"');
  found("TOML access_key", (v) => 'access_key = "' + v + '"');
  found("YAML api_key", (v) => "api_key: " + v);
  found("YAML secret", (v) => "secret: " + v);
  found("YAML token with a dotted prefix", (v) => "db.token: " + v);
  found("JSON apiKey hex", (v) => '{"apiKey":"' + v + '"}', 32);
  found("PG password name", (v) => "PG" + word + "=" + v);
  found("MYSQL_PWD", (v) => "MYSQL_PWD=" + v);
  found("REDIS password", (v) => "REDIS_" + word + "=" + v);
  found("bare password name", (v) => word + "=" + v);
  found("x-api-key header", (v) => "x-api-key: " + v);
  found("api-key header", (v) => "api-key: " + v);
  found("X-Auth-Token header", (v) => "X-Auth-Token: " + v);
  found("quoted x-api-key", (v) => '"x-api-key": "' + v + '"');
  found("--token", (v) => "cli --token " + v);
  found("--password=", (v) => "cli --password=" + v);
  found("--api-key", (v) => "cli --api-key " + v);
  found("--secret", (v) => "cli --secret " + v);
  found("--client-secret=", (v) => "cli --client-secret=" + v);
  found("curl -u password", (v) => "curl -u admin:" + v + " https://x.test");
  found("curl --user password", (v) => "curl --user admin:" + v + " https://x.test");
  ok("CTX curl -u masks the password and not the user", (() => {
    const v = secret(14);
    const f = finds("curl -u svc_admin:" + v + " https://x.test");
    return f.length === 1 && f[0] === v;
  })());
  found("SAS sig", (v) => "https://x.test/f?sv=2024&sig=" + v + "&se=2030", 43);
  found("S3 X-Amz-Signature", (v) => "https://x.test/f?X-Amz-Signature=" + v, 64);
  found("GCS X-Goog-Signature", (v) => "https://x.test/f?X-Goog-Signature=" + v, 40);
  ok("CTX bcrypt password_hash", (() => {
    const h = "$2b$12$" + rnd(53, "./" + ALNUM);
    return finds('password_hash: "' + h + '"').includes(h);
  })());
  ok("CTX a quoted field is claimed by the field rule", scan('{"password": "' + secret() + '"}')[0]?.rule === "Secret Field");

  kept("a type annotation", "password: string");
  kept("a type name", "token: Token");
  kept("a getter call", "secret = getSecret()");
  kept("an input call", "password = input()");
  kept("an env lookup", "apiKey: process.env.SERVICE_KEY");
  kept("a validation rule", '"password": "required|min:8"');
  kept("max_tokens", "max_tokens: 4096");
  kept("total_tokens", "total_tokens: 1234567890");
  kept("input_tokens", "input_tokens: 12345678");
  kept("token_count", "token_count: 123456789");
  kept("a tokenizer name", 'tokenizer: "bert-base-uncased"');
  kept("secret_name", 'secret_name: "my-db-credentials"');
  kept("secretRef", 'secretRef: "' + secret(16) + '"');
  kept("secretKeyRef", "secretKeyRef: {name: db}");
  kept("keyboard", 'keyboard: "layout-us-intl-2"');
  kept("monkey", 'monkey: "business-banana-1"');
  kept("passwordless", 'passwordless: "' + secret(16) + '"');
  kept("tokenize", 'tokenize: "' + secret(16) + '"');
  kept("a variable reference", "password: " + D + "DB_PASSWORD}");
  kept("a CI template slot", "password: " + D + "{ secrets.DB_PASSWORD }}");
  kept("an angle placeholder", "password: <your-password>");
  kept("a Jinja slot", 'password: "{{ vault_db_pw }}"');
  kept("null", "password: null");
  kept("REDACTED", 'password: "REDACTED"');
  kept("changeme", 'password: "changeme"');
  kept("asterisks", 'password: "************"');
  kept("a truncated key", 'api_key: "sk-ant-abcd..."');
  kept("a slug", 'password: "hello-world-app"');
  kept("a camelCase name", 'secret: "myApplicationSecretName"');
  kept("a CSRF token", "csrf-token: " + secret());
  kept("a public token", 'public_token = "' + secret() + '"');
  kept("a next_page_token", 'next_page_token: "' + secret() + '"');
  kept("a pageToken", 'pageToken: "' + secret() + '"');
  kept("a path", "password: /etc/app/secrets/db_password");
  kept("a URL", "token: https://example.com/oauth/token");
  kept("a date", "token: 2024-10-01");
  kept("a repeated filler", 'password: "' + "7".repeat(14) + 'k"');
  kept("an object access", "secret: this.config.secretKey");
  kept("a property chain", "token: data?.items.apiKey");
  kept("a publishable key", 'api_key: "pk_live_' + rnd(24) + '"');
  kept("--password-stdin", "docker login --password-stdin");
  kept("--token-file", "cli --token-file ./token.txt");
  kept("curl -u placeholder", "curl -u <user:password> https://x.test");
  kept("curl -u variable", "curl -u admin:$ADMIN_PASS https://x.test");
  kept("a password_hash that is not a hash", 'password_hash: "bcrypt"');
  kept("a signature word", "https://x.test/?signature=ordinary-text");

  // One denial per shape, so a deny line cannot go dead unnoticed.
  const shapes: [string, string, boolean?][] = [
    ["Code lookup", "process.env.SERVICE_KEY"],
    ["Call expression", "getSecret()"],
    ["Template expression", D + "{ secrets.KEY }}", true],
    ["Filler", "7".repeat(12) + "k"],
    ["Command substitution", "\x60cat key\x60", true],
    ["HTML-escaped bracket", "&lt;YOURKEY&gt;"],
    ["ARN", "arn:aws:iam::aws:policy/Name"],
    ["Public key prefix", "pk_test_" + rnd(20)],
    ["Masked or truncated", "sk-ant-abcd..."],
    ["Plain keyword", "undefined"],
    ["Validation rule", "required|min:8"],
    ["Words joined", "primary-secret-name"],
    ["Relative path", "cms/sites/passwords#edit"],
    ["Versioned name", "jjwt-jackson-0.11.2"],
    ["Dotted accessor", "this.config.secret_key2"],
    ["Dotted words", "data?.items.apiKey"],
    ["Hyphenated name", "pg-main-replica-02"],
    ["Low variety", "abcabcabcabc9"],
    ["Glued assignment", "abcdef=ghijklmnop"],
    ["PEM marker", "-----BEGIN"],
    ["Environment variable name", "GITHUB_TOKEN2"],
  ];
  for (const [name, sample, everywhere] of shapes) {
    ok("CTX deny " + name, denialOf(sample, "Secret Field")?.name === name);
    ok("CTX deny " + name + (everywhere ? " applies to every rule" : " is for field rules only"), (denialOf(sample, "Environment Variable Secret")?.name === name) === !!everywhere);
  }

  // The env rule keeps every name it had and gains the glued ones.
  for (const name of ["PG" + word, "MYSQL_PWD", "REDIS_" + word, "DB_" + word, "DB-" + word, "MY_API_KEY", "SERVICE_TOKEN"]) {
    const v = secret(16);
    ok("CTX env rule " + name.replace(word, "<W>"), finds(name + "=" + v).includes(v));
    ok("CTX .env parser accepts " + name.replace(word, "<W>"), looksLikeSecret(name));
  }

  // Vendor formats: the rule that claims each value, and nothing near it.
  const ruleOf = (v: string) => scan("see " + v + " now").map((f: any) => f.rule + ":" + f.value.length);
  const claim = (label: string, v: string, name: string) => ok("CTX " + label + " is " + name, ruleOf(v).join() === name + ":" + v.length);
  claim("sk-ant-api03", "sk-ant-api03-" + rnd(80), "Anthropic API Key");
  claim("sk-ant-admin01", "sk-ant-admin01-" + rnd(80), "Anthropic API Key");
  claim("sk-ant other type", "sk-ant-zzy77-" + rnd(60), "Anthropic API Key");
  claim("sk-proj", "sk-proj-" + rnd(60), "OpenAI API Key");
  claim("sk-or-v1", "sk-or-v1-" + hex(64), "OpenRouter API Key");
  claim("sk-svcacct", "sk-svcacct-" + rnd(40), "OpenAI Service Key");
  claim("sk-admin", "sk-admin-" + rnd(40), "OpenAI Admin Key");
  claim("sk-lf", "sk-lf-" + hex(8) + "-" + hex(4) + "-" + hex(4) + "-" + hex(4) + "-" + hex(12), "Langfuse Secret Key");
  claim("sk- 48", "sk-" + rnd(48), "OpenAI API Key (legacy, 48)");
  claim("sk- 32 hex", "sk-" + hex(32), "DeepSeek API Key");
  claim("AVNS_", "AVNS_" + rnd(19, ALNUM + "_-"), "Aiven Service Password");
  claim("Resend", "re_" + rnd(8) + "_" + rnd(24), "Resend API Key");
  claim("skp_ 32", "skp_" + rnd(32), "FC API Key");
  claim("skp_sb_", "skp_sb_" + rnd(43, ALNUM + "_-"), "FC API Key");
  claim("hvs. with _ and -", "hvs." + rnd(60) + "_" + rnd(10) + "-" + rnd(20), "HashiCorp Vault Token");
  claim("hvs. alphanumeric", "hvs." + rnd(24), "HashiCorp Vault Token");
  claim("Composio", "ak_" + rnd(19) + "7", "Composio API Key");
  claim("absec_", "absec_" + rnd(32), "absec_ App Secret");
  claim("sba_", "sba_" + hex(40), "sba_ Token");
  const tg = String(1e8 + (seed % 9e8)) + ":" + rnd(35, ALNUM + "_-");
  claim("Telegram", tg, "Telegram Bot Token");
  for (const c of ["7", "Q", "_", "-"]) {
    const v = "123456789:" + "a".repeat(34) + c;
    ok("CTX Telegram body with a lone " + c + " is masked", finds("bot " + v).includes(v));
  }
  ok("CTX Telegram inside a sentence", finds("send it to bot " + tg + " today, then").includes(tg));
  ok("CTX Telegram in an API URL", finds("https://api.telegram.org/bot" + tg + "/getMe").includes(tg));
  ok("CTX Telegram has no gate and still runs", literalPrefix(RULES.find((r: any) => r.name === "Telegram Bot Token").re.source) === "");
  for (const [label, v] of [
    ["break_", "break_" + rnd(20)],
    ["task_", "task_" + rnd(20)],
    ["a hyphen before ak_", "my-ak_" + rnd(20)],
    ["a letter before ak_", "x" + "ak_" + rnd(19) + "7"],
    ["a snake_case ak_", "ak_some_snake_case_name"],
    ["an ak_ one character long", "ak_" + rnd(19) + "7" + "z"],
    ["a short AVNS_", "AVNS_" + rnd(18)],
    ["a glued AVNS_", "x" + "AVNS_" + rnd(19)],
    ["a 31-hex sk-", "sk-" + hex(31)],
    ["a 33-hex sk-", "sk-" + hex(33)],
    ["a glued task-hex", "task-" + hex(32)],
    ["a 7-digit Telegram", "1234567:" + rnd(35)],
    ["an 11-digit Telegram", "12345678901:" + rnd(35)],
    ["a short Telegram tail", "123456789:" + rnd(34)],
    ["a lower-case-only Telegram body", "123456789:" + rnd(35, "abcdefghijklmnopqrstuvwxyz")],
  ] as [string, string][]) kept(label, v);

  // The fixed head is what a fake keeps.
  const heads: [string, string][] = [
    ["Anthropic API Key", "sk-ant-admin01-"],
    ["JWT Token", "eyJ"],
    ["Composio API Key", "ak_"],
    ["Telegram Bot Token", ""],
  ];
  for (const [name, head] of heads) {
    const r = RULES.find((x: any) => x.name === name);
    ok("CTX fixed head of " + name, fixedHead(r.re.source) === head);
  }
  for (const [label, v, keep] of [
    ["sk-ant-api03-", "sk-ant-api03-" + rnd(80), "sk-ant-api03-"],
    ["sk-ant-admin01-", "sk-ant-admin01-" + rnd(80), "sk-ant-admin01-"],
    ["sk-ant-oat01-", "sk-ant-oat01-" + rnd(80), "sk-ant-oat01-"],
    ["an unknown sk-ant type", "sk-ant-zzy77-" + rnd(60), "sk-ant-"],
    ["eyJ", "eyJ" + rnd(20) + ".eyJ" + rnd(30) + "." + rnd(30), "eyJ"],
  ] as [string, string, string][]) {
    const vault = new Vault();
    const fake = vault.maskOf(v);
    ok("CTX the fake of " + label + " keeps " + keep, fake.startsWith(keep) && fake !== v && fake.length === v.length);
  }
  ok("CTX a JWT whose header opens eyA is still masked", (() => {
    const j = "eyA" + rnd(20) + ".eyJ" + rnd(30) + "." + rnd(30);
    return finds("auth " + j + " end").includes(j);
  })());
  ok("CTX hvs. glued to a letter is still masked", (() => {
    const h = "hvs." + rnd(30, ALNUM + "_-");
    return finds("x" + h).includes(h);
  })());
  ok("CTX a JWT glued to a letter, digit, _ or - is still masked", (() => {
    const j = "eyJ" + rnd(20) + ".eyJ" + rnd(30) + "." + rnd(30);
    return ["x", "7", "_", "-"].every((c) => finds(c + j).includes(j));
  })());
  ok("CTX a JWT whose header opens eyA keeps its left edge", scan("x" + "eyA" + rnd(20) + ".eyJ" + rnd(30) + "." + rnd(30)).length === 0);
  for (const run of ["eyJ", "eyJ=", "ey", "eyJ" + "a".repeat(10) + "."]) {
    const t1 = performance.now();
    scan(run.repeat(Math.ceil(2e6 / run.length)));
    ok("CTX a 2 MB run of " + run + " scans in under 250 ms", performance.now() - t1 < 250);
  }

  // A call-shaped value is refused by the field rules and the URL rule, and nowhere else.
  const call = "Abc12716()";
  ok("CTX the env rule masks a call-shaped value", scan("DB_" + word + "=" + call)[0]?.rule === "Environment Variable Secret");
  ok("CTX the env rule masks a call-shaped value after a dash", scan("DB-" + word + "=" + call).length === 1);
  ok("CTX a call is denied under the URL rule", denialOf("getSecret()", "Credential in URL")?.name === "Call expression");
  for (const [name, sample] of [["Template expression", D + "{ secrets.KEY }}"], ["Command substitution", "$(pass show x)"]]) {
    ok("CTX " + name + " is denied under the env rule", denialOf(sample!, "Environment Variable Secret")?.name === name);
  }

  // A dotted accessor is code under the URL rule, but a dotted token with a digit run is not.
  ok("CTX a property accessor is denied under the URL rule", denialOf("config.auth.token", "Credential in URL")?.name === "Property accessor");
  ok("CTX a property accessor is not denied under the env rule", denialOf("config.auth.token", "Environment Variable Secret") === undefined);
  ok("CTX a dotted value with a digit run is not an accessor", denialOf("abc.def.ghi4567", "Credential in URL") === undefined);
  kept("a property accessor", "token = config.auth.token");
  kept("a pg- name ending in a number", "password: pg-main-replica-2");

  // 12 characters or more under a field name; 8 to 11 only when they look generated.
  const field = (v: string) => scan('{"password": "' + v + '"}').some((f: any) => f.value === v);
  ok("CTX Secret Field takes a 9-character mixed value", field("Xy7#kq9Lm"));
  ok("CTX Secret Field takes an 8-character mixed value", field("Xy7#kq9L"));
  ok("CTX Secret Field takes an 11-character mixed value", field("aB3dE5gH7jK"));
  for (const [label, v] of [
    ["a plain word", "Wonderful"],
    ["a lower-case word and digit", "wonderful1"],
    ["letters of one case and a digit", "abcdefg12"],
    ["a snake_case name", "my_user_id"],
    ["digits only", "12345678"],
    ["a lower-case hex-like id", "a1b2c3d4"],
  ] as [string, string][]) ok("CTX Secret Field leaves " + label + " alone", !field(v));
  ok("CTX Secret Field still takes 12 lower-case letters and a digit", field("abcdefghijk7"));

  // A run like api_key=api_key=… began a JWT attempt at every "ey" inside it.
  const t0 = performance.now();
  scan("api_key=".repeat(60000));
  ok("CTX a 480 KB run of api_key= scans in linear time", performance.now() - t0 < 1500);
}

const { checkPatterns } = await import("./pattern-check");
const { checkStore } = await import("./store-check");
const { checkCore } = await import("./core-check");
checkPatterns(ok);
await checkStore(ok);
await checkCore(ok);

console.log(`\npassed ${pass}, failed ${fail}`);
if (fail) process.exit(1);
