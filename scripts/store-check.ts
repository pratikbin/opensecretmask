// Persistence and ledger checks, moved out of unit-check.ts to stay under 1100 lines.
// unit-check.ts calls checkStore with its own `ok`, so the pass count is shared.
import { Vault } from "../hooks/vault";
import { load, save, prune, identityKey, resetKnownStore } from "../hooks/vault/persist";
import { elide, secretsTable, provenance, age } from "../hooks/events/command";

const KEY = "sk-ant-api03-" + "A".repeat(40);

const snap = (entries: unknown[]) => ({ version: 1, entries });
/** An in-memory store port; `peek` reads what was last saved. */
function memPort(initial: unknown, readFile: (path: string) => Promise<string> = async () => "") {
  let stored = initial;
  let version = 1;
  return {
    get: async () => ({ value: stored, version }),
    set: async (_k: string, v: unknown, ifVersion?: number) => {
      if (ifVersion !== undefined && ifVersion !== version) return false;
      stored = v;
      version++;
      return true;
    },
    readFile,
    peek: () => stored as { entries: any[] } | undefined,
  };
}

export async function checkStore(ok: (name: string, condition: boolean) => void) {
  // persistence round trip: env ref carries no secret
  {
    const v = new Vault();
    v.register("hunter2-correct-horse-staple", { kind: "env", file: "/p/.env", key: "DB_PASSWORD" });
    const entries = v.entries();
    const json = JSON.stringify(entries);
    ok("P env entry stores no secret", !json.includes("hunter2-correct-horse-staple"));
    ok("P env entry is a pointer", entries[0].kind === "env" && entries[0].key === "DB_PASSWORD");

    const port = memPort(undefined, async (p: string) =>
        p === "/p/.env" ? "DB_PASSWORD=hunter2-correct-horse-staple\n" : "");
    await save(port, entries, 120);
    const resolved = await load(port, 120);
    ok(
      "P env entry rebinds from .env",
      resolved.length === 1 && resolved[0].secret === "hunter2-correct-horse-staple",
    );

    // literal entry does store the value, and expires
    const v2 = new Vault();
    v2.register(KEY);
    const lit = v2.entries(Date.now() - 200 * 86400000);
    ok("P literal entry stores value", JSON.stringify(lit).includes(KEY));
    ok("P literal expires past window", prune(lit, 120, Date.now()).length === 0);
    ok(
      "P env never expires",
      prune(
        entries.map((e) => ({ ...e, at: 0 })),
        120,
        Date.now(),
      ).length === 1,
    );
  }

  // RC reconciling a save against the store, not overwriting it. Two sessions
  // share one store file, and a session's own snapshot only grows — so a save
  // that just writes "everything I hold" resurrects anything a concurrent
  // session purged since this one loaded. That happened twice in one day.
  {
    const literal = (secret: string, fake: string) => ({
      kind: "literal" as const,
      fake,
      secret,
      at: Date.now(),
    });
    ok(
      "RC identityKey ignores the fake",
      (() => {
        const a = literal("hunter2-correct-horse-one", "sk-ant-api03-aaaa");
        const b = { ...a, fake: "sk-ant-api03-bbbb" };
        return identityKey(a) === identityKey(b);
      })(),
    );
    ok(
      "RC identityKey separates env by file and key, not by value",
      (() => {
        const a = { kind: "env" as const, fake: "x", file: "/p/.env", key: "A", at: 0 };
        const b = { ...a, key: "B" };
        return identityKey(a) !== identityKey(b);
      })(),
    );

    {
      // A purge on disk must survive this session's next save, even though this
      // session's own vault never learned the entry was gone.
      const gone = literal("hunter2-correct-horse-gone", "sk-ant-api03-gggg");
      const port = memPort(snap([gone]));
      resetKnownStore();
      await load(port, 120); // seeds `known` with `gone`'s identity
      port.set("", snap([])); // another session purges it, out from under this one
      await save(port, [gone], 120); // this session still holds it; save() must not restore it
      ok("RC a purge is not resurrected by a stale save", port.peek()!.entries.length === 0);
    }

    {
      // A genuinely new entry, never seen on disk or by this session before,
      // must still be added — reconciling is not a synonym for "never write".
      const known = literal("hunter2-correct-horse-known", "sk-ant-api03-kkkk");
      const fresh = literal("hunter2-correct-horse-fresh", "sk-ant-api03-ffff");
      const port = memPort(snap([known]));
      resetKnownStore();
      await load(port, 120);
      await save(port, [known, fresh], 120);
      const secrets = port.peek()!.entries.map((e: any) => e.secret);
      ok("RC a genuinely new entry is added", secrets.includes("hunter2-correct-horse-fresh"));
    }

    {
      // A concurrent session's own new entry, which this session never adopted,
      // must not be dropped just because this session's own snapshot omits it.
      const mine = literal("hunter2-correct-horse-mine", "sk-ant-api03-mmmm");
      const theirs = literal("hunter2-correct-horse-theirs", "sk-ant-api03-tttt");
      const port = memPort(snap([mine]));
      resetKnownStore();
      await load(port, 120);
      port.set("", snap([mine, theirs])); // the other session adds its own entry
      await save(port, [mine], 120); // this session never saw `theirs`
      const secrets = port.peek()!.entries.map((e: any) => e.secret);
      ok(
        "RC a concurrent addition is not clobbered",
        secrets.includes("hunter2-correct-horse-theirs"),
      );
    }

    {
      // A read failure must skip the save outright, not read as "disk was
      // empty" — that would silently erase every entry a concurrent session
      // has written.
      const theirs = literal("hunter2-correct-horse-guard", "sk-ant-api03-uuuu");
      const mem = memPort(snap([theirs]));
      const port = {
        ...mem,
        get: async () => {
          throw new Error("store unreadable");
        },
      };
      resetKnownStore();
      await save(port, [], 120);
      ok(
        "RC a read failure skips the save rather than erasing the store",
        mem.peek()!.entries.length === 1,
      );
    }

    {
      // Another session purges the store between this save's read and its write.
      const theirs = literal("race-" + "a1".repeat(12), "race-fake-" + "b2".repeat(10));
      const mem = memPort(snap([theirs]));
      let raced = false;
      const port = {
        ...mem,
        get: async () => {
          const read = await mem.get();
          if (!raced) await mem.set("", snap([]));
          raced = true;
          return read;
        },
      };
      resetKnownStore();
      ok("RC a save beaten to the store reports it", (await save(port, [], 120)) === false);
      ok("RC a purge between read and write is not undone", mem.peek()!.entries.length === 0);
      ok("RC the next save lands", (await save(port, [], 120)) === true);
    }

    {
      // An engine before 2.1.333 ignores the versioned read and answers the bare snapshot.
      const mem = memPort(snap([literal("old-" + "c3".repeat(12), "old-fake-" + "d4".repeat(10))]));
      const port = { ...mem, get: async () => mem.peek() as any };
      resetKnownStore();
      ok("RC an unversioned engine leaves the store alone", !(await save(port, [], 120)) && mem.peek()!.entries.length === 1);
    }

    resetKnownStore();
  }

  // DS a degraded store. Everything below reached the vault through `load()`
  // once, and the empty case made every later mask() cut between every
  // character of every string. The happy-path round trip above cannot see any
  // of it, which is why the bug shipped with 85 checks green.
  {
    const portFor = (stored: unknown, files: Record<string, string> = {}) => ({
      ...memPort(stored, async (p) => {
        const text = files[p];
        if (text === undefined) throw new Error("ENOENT");
        return text;
      }),
      set: async () => true,
    });
    const envEntry = {
      kind: "env",
      fake: "sk-ant-api03-ffff",
      file: "/p/.env",
      key: "TOKEN",
      at: Date.now(),
    };

    const drops = async (label: string, env: string | undefined) => {
      const files = env === undefined ? {} : { "/p/.env": env };
      const got = await load(portFor(snap([envEntry]), files), 120);
      ok(`DS drops ${label}`, got.length === 0);
    };
    await drops("an emptied key", "TOKEN=");
    await drops("a key emptied with quotes", 'TOKEN=""');
    await drops("a value under the minimum", "TOKEN=abc");
    await drops("a key that is gone", "OTHER=hunter2-correct-horse");
    await drops("a file that no longer reads", undefined);

    const kept = await load(
      portFor(snap([envEntry]), { "/p/.env": "TOKEN=hunter2-correct-horse" }),
      120,
    );
    ok("DS keeps a key that still resolves", kept.length === 1);

    // A store written by an older or broken writer, straight from JSON.
    const literal = { kind: "literal", fake: "sk-ant-api03-gggg", secret: "", at: Date.now() };
    const badLiteral = await load(portFor(snap([literal])), 120);
    ok("DS an empty literal does not resolve", badLiteral.length === 0);
    ok(
      "DS an empty literal never survives adoption",
      (() => {
        const v = new Vault();
        for (const r of badLiteral) v.adopt(r.entry.fake, r.secret);
        return v.size === 0 && v.mask("hello world") === "hello world";
      })(),
    );

    for (const [label, raw] of [
      ["a missing store", undefined],
      ["a store of the wrong version", { version: 99, entries: [] }],
      ["a store whose entries are not an array", { version: 1, entries: "nope" }],
      ["a store entry of the wrong shape", snap([{ kind: "env", fake: 1 }])],
      ["a store that throws on read", "THROW"],
    ] as [string, unknown][]) {
      const port =
        raw === "THROW"
          ? {
              ...portFor(undefined),
              get: async () => {
                throw new Error("store gone");
              },
            }
          : portFor(raw);
      ok(`DS survives ${label}`, (await load(port, 120)).length === 0);
    }

    // The invariant the whole file exists to protect: whatever the store says,
    // a vault built from it leaves ordinary text alone.
    const v = new Vault();
    for (const bad of ["", " ", "\n", "a", "short"]) v.adopt(`sk-ant-api03-${bad || "x"}zz`, bad);
    ok("DS no short or blank secret enters the map", v.size === 0);
    ok(
      "DS ordinary text is untouched by a poisoned store",
      v.mask("the quick brown fox") === "the quick brown fox",
    );
  }

  // LG the ledger behind /osm-secrets
  {
    ok("LG elide hides the middle only", elide("0123456789") === "0123•••789");
    ok("LG elide leaves both ends", elide(KEY).startsWith("sk-ant-") && elide(KEY).endsWith("AAA"));
    ok("LG elide keeps the length", elide(KEY).length === KEY.length);

    const v = new Vault();
    v.register(KEY, { file: "/work/.env", key: "ANTHROPIC_API_KEY" });
    const fake = v.maskOf(KEY);
    v.mask(`use ${KEY} twice: ${KEY}`, "Bash");
    v.unmask(`curl ${fake}`);

    const [entry] = v.ledger();
    ok(
      "LG ledger records the env source",
      entry.file === "/work/.env" && entry.key === "ANTHROPIC_API_KEY",
    );
    ok("LG ledger counts substitutions", entry.masked === 2 && entry.restored === 1);
    ok("LG ledger pairs the fake with the secret", entry.fake === fake && entry.secret === KEY);

    const noted = new Vault();
    const found = noted.mask(`token ${KEY}`, "Read");
    const [seen] = noted.ledger();
    ok("LG ledger names the rule that fired", seen.rule !== "detected" && seen.rule.length > 0);
    ok("LG ledger names the channel", seen.where === "Read" && found !== "");

    // A capture-group rule's evidence is the context it matched, not the
    // extracted value's own shape: `DB_PASSWORD=hunter2-…` carries the rule,
    // `hunter2-…` alone carries nothing a whole-value rule would recognise.
    // Re-deriving the rule by re-scanning the bare value after the fact — what
    // mask() used to do — mislabels every context-caught secret `detected`,
    // which is indistinguishable from "no rule fired" and made an unrelated
    // debt of stale store entries look like the ruleset's fault.
    const ctxVault = new Vault();
    ctxVault.mask("DB_PASSWORD=hunter2-correct-horse-battery-staple", "Bash");
    const [ctxSeen] = ctxVault.ledger();
    ok(
      "LG a context-caught secret keeps its real rule name",
      ctxSeen.rule === "Environment Variable Secret",
    );

    // What the store carries back: the row must still name the rule, the
    // channel and the first sighting, not the moment of the reload.
    const next = new Vault();
    for (const e of v.entries())
      next.adopt(
        e.fake,
        e.kind === "env" ? KEY : e.secret,
        e.kind === "env" ? { file: e.file, key: e.key } : undefined,
        e,
      );
    const carried = next.ledger()[0];
    ok(
      "LG provenance survives the store",
      carried.rule === entry.rule && carried.where === entry.where,
    );
    ok("LG first sighting survives the store", carried.at === entry.at);
    ok("LG table row has exactly one pair", secretsTable(v.ledger())[1]!.split("→").length === 2);
    ok(
      "LG table row names the rule and the channel",
      secretsTable(v.ledger())[1]!.includes(entry.rule) &&
        secretsTable(v.ledger())[1]!.includes(entry.where),
    );

    const table = secretsTable(v.ledger());
    ok("LG table never prints the whole secret", !table.join("\n").includes(KEY));
    ok("LG table pairs each secret with its fake", table.join("\n").includes(fake.slice(0, 10)));
    ok(
      "LG table keeps every row on one line",
      table.every((l: string) => !l.includes("\n") && l.length < 140),
    );
    ok("LG table says so when empty", secretsTable([])[0].includes("no secrets"));

    ok("LG provenance names the env file", provenance({ ...entry }).includes("/work/.env"));
    ok(
      "LG provenance does not repeat where it already equals file",
      // register() always sets where to the file itself for an env secret, so
      // showing both would spend half the budget saying the same path twice.
      (provenance({ ...entry }).match(/\/work\/\.env/g) ?? []).length === 1,
    );
    ok(
      "LG provenance falls back to where when there is no file",
      provenance(seen).includes(seen.where),
    );
    ok(
      "LG provenance is bounded even for a long rule name",
      provenance({ ...entry, rule: "X".repeat(80), file: undefined, key: undefined }).length <= 29,
    );

    const now = Date.now();
    ok("LG age counts seconds", age(now - 5_000, now) === "5s");
    ok("LG age counts minutes", age(now - 5 * 60_000, now) === "5m");
    ok("LG age counts hours", age(now - 5 * 3_600_000, now) === "5h");
    ok("LG age counts days", age(now - 5 * 86_400_000, now) === "5d");
    ok("LG age never goes negative", age(now + 10_000, now) === "0s");

    ok("LG table row shows the age", secretsTable(v.ledger(), Date.now())[1]!.includes("ago)"));
  }
}
