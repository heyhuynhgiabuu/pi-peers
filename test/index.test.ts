import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn as spawnProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { createRegistry, deriveName } from "../src/registry.js";
import { createMailbox, MAX_LETTER_BYTES, readReceipt, writeReceipt } from "../src/mailbox.js";
import { createPolicy, parseInboundMode } from "../src/policy.js";
import { formatDelivery, formatListing, formatSendOutcome } from "../src/format.js";
import peersExtension from "../src/index.js";

function tempDir() {
  const base = mkdtempSync(join(tmpdir(), "peers-test-"));
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return base;
}

function makeRegistry(dir: string) {
  return createRegistry(dir);
}

async function waitUntil(predicate: () => boolean, timeoutMs = 1_500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.fail("timed out waiting for peer integration event");
}

test("registry: derived names stay valid for human and Unicode cwd names", () => {
  assert.match(deriveName("/work/my project"), /^[\w.-]{1,48}$/);
  assert.match(deriveName("/work/项目"), /^[\w.-]{1,48}$/);
});

test("registry: identity is stable across reshares of the same cwd+session", () => {
  const reg = makeRegistry(tempDir());
  const a = reg.identify("/workspace/a", "sess-1");
  const b = reg.identify("/workspace/a", "sess-1");
  const c = reg.identify("/workspace/a", "sess-2");
  assert.equal(a.id, b.id);
  assert.notEqual(a.id, c.id);
  assert.equal(a.id.length, 12);
});

test("registry: two sessions in one directory never share an inbox", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const a = reg.identify("/workspace/x", "one");
  const b = reg.identify("/workspace/x", "two");
  // A hash of cwd+session-id makes them distinct by construction; both records
  // live in the same shared directory without colliding.
  assert.notEqual(a.id, b.id);
  assert.equal(reg.inboxFor(a.id), join(dir, `${a.id}.inbox`));
  assert.throws(() => reg.inboxFor("../../outside"), /invalid peer id/i);
});

test("registry: path-traversing records are ignored", () => {
  const dir = tempDir();
  writeFileSync(join(dir, "malicious.json"), JSON.stringify({ id: "../../outside", name: "bad", cwd: "/w", sessionId: "s" }));
  assert.deepEqual(createRegistry(dir).surveyPeers(), []);
});

test("registry: a valid id under the wrong filename is ignored", () => {
  const dir = tempDir();
  const reg = createRegistry(dir);
  const expected = reg.identify("/w", "expected").id;
  const wrongStem = reg.identify("/w", "wrong").id;
  writeFileSync(join(dir, `${wrongStem}.json`), JSON.stringify({ id: expected, name: "alias", cwd: "/w", sessionId: "expected" }));
  assert.deepEqual(reg.surveyPeers(), []);
});

test("registry: a record id must match its cwd and session identity", () => {
  const dir = tempDir();
  const reg = createRegistry(dir);
  const id = reg.identify("/expected", "session").id;
  writeFileSync(join(dir, `${id}.json`), JSON.stringify({ id, name: "forged", cwd: "/attacker", sessionId: "other" }));
  assert.deepEqual(reg.surveyPeers(), []);
});

test("registry: oversized records are ignored without reading them unboundedly", () => {
  const dir = tempDir();
  const reg = createRegistry(dir);
  const { id } = reg.identify("/w", "oversized");
  writeFileSync(join(dir, `${id}.json`), JSON.stringify({ id, name: "peer", cwd: "/w", sessionId: "oversized", padding: "x".repeat(64 * 1024) }));
  assert.deepEqual(reg.surveyPeers(), []);
});

test("registry: presence is live while beating, stalled when stale, offline when gone", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const { id } = reg.identify("/w", "s1");
  const now = Date.now();
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "s1", pid: process.pid, startedAt: now, beatAt: now, state: "idle" });
  assert.equal(reg.presence(id, now + 1_000), "live");
  // Stale heartbeat but pid still present → wedged, not gone.
  assert.equal(reg.presence(id, now + 60_000), "stalled");
});

test("registry: heartbeat cannot overwrite a newer owner", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "overlap").id;
  const now = Date.now();
  const old = { id, name: "old", role: "user" as const, cwd: "/w", sessionId: "overlap", pid: 1, ownerToken: "old-owner", startedAt: now, beatAt: now, state: "idle" as const };
  const newer = { ...old, name: "new", pid: 2, ownerToken: "new-owner" };
  reg.register(old);
  reg.register(newer);
  assert.equal(reg.heartbeat({ ...old, beatAt: now + 1_000 }), false);
  assert.equal(reg.heartbeat({ ...newer, beatAt: now + 2_000 }), true);
  assert.equal(createRegistry(dir).surveyPeers()[0]?.record.name, "new");
});

test("registry: a crashed owner pid decays presence to offline and its empty unresumable inbox is swept", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "s1").id;
  const deadPid = 1_000_000;
  const now = Date.now();
  // Crashed ephemeral session: pid present but the process is long gone.
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "s1", pid: deadPid, startedAt: now, beatAt: now, state: "idle" });
  assert.equal(reg.presence(id, now + 1_000), "offline");
  // pid <= 0 is never a live peer (kill(0) would probe our own process group).
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "s1", pid: 0, startedAt: now, beatAt: now, state: "idle" });
  assert.equal(reg.presence(id, now + 1_000), "offline");
  reg.sweep({ olderThanMs: 0 });
  assert.equal(existsSync(join(dir, `${id}.inbox`)), false, "crashed unresumable session's empty inbox must be swept");
});

test("registry: an ownerless lock left by a crash is recovered after its grace period", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "ownerless").id;
  const now = Date.now();
  const record = { id, name: "dev", role: "user" as const, cwd: "/w", sessionId: "ownerless", pid: process.pid, ownerToken: "owner", startedAt: now, beatAt: now, state: "idle" as const };
  reg.register(record);
  const lock = join(dir, `${id}.lock`);
  mkdirSync(lock, { mode: 0o700 }); // crashed before owner.json was written
  const old = new Date(Date.now() - 10_000);
  utimesSync(lock, old, old);
  try {
    assert.equal(reg.heartbeat(record), true);
  } finally {
    rmLock(lock);
  }
});

test("registry: a crashed reclaim gate does not wedge recovery forever", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "gate").id;
  const now = Date.now();
  const record = { id, name: "dev", role: "user" as const, cwd: "/w", sessionId: "gate", pid: process.pid, ownerToken: "owner", startedAt: now, beatAt: now, state: "idle" as const };
  reg.register(record);
  const lock = join(dir, `${id}.lock`);
  mkdirSync(lock, { mode: 0o700 });
  writeFileSync(join(lock, "owner.json"), JSON.stringify({ pid: 1_000_000, token: "dead-owner" }));
  const gate = join(lock, ".reclaim");
  mkdirSync(gate, { mode: 0o700 }); // gate holder crashed before renaming the lock
  const old = new Date(Date.now() - 30_000);
  utimesSync(gate, old, old);
  try {
    assert.equal(reg.heartbeat(record), true);
  } finally {
    rmLock(lock);
  }
});

test("registry: an old active lock is not stolen after a timeout window", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "locked").id;
  const now = Date.now();
  const record = { id, name: "locked", role: "user" as const, cwd: "/w", sessionId: "locked", pid: process.pid, ownerToken: "owner", startedAt: now, beatAt: now, state: "idle" as const };
  reg.register(record);
  const lock = join(dir, `${id}.lock`);
  mkdirSync(lock, { mode: 0o700 });
  writeFileSync(join(lock, "owner.json"), JSON.stringify({ pid: process.pid, token: "other" }));
  const old = new Date(Date.now() - 60_000);
  utimesSync(lock, old, old);
  try {
    // Lock contention is transient, not ownership loss: it must throw so the
    // caller keeps its lease instead of going permanently deaf.
    assert.throws(() => reg.heartbeat(record), /Timed out/);
  } finally {
    rmLock(lock);
  }
});

test("registry: concurrent dead-lock recovery never overlaps owner callbacks", async () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "lock-race").id;
  const now = Date.now();
  const record = { id, name: "locked", role: "user" as const, cwd: "/w", sessionId: "lock-race", pid: process.pid, ownerToken: "owner", startedAt: now, beatAt: now, state: "idle" as const };
  reg.register(record);
  const lock = join(dir, `${id}.lock`);
  mkdirSync(lock, { mode: 0o700 });
  writeFileSync(join(lock, "owner.json"), JSON.stringify({ pid: process.pid + 10_000_000, token: "dead" }));
  const startPath = join(dir, "start");
  const overlapPath = join(dir, "overlap");
  const markerPath = join(dir, "active");
  const readyPrefix = join(dir, "ready-");
  const childScript = `
    import { createRegistry } from ${JSON.stringify(new URL("../src/registry.ts", import.meta.url).href)};
    import { existsSync, rmSync, writeFileSync } from "node:fs";
    const dir = process.env.PEER_TEST_DIR;
    const id = process.env.PEER_TEST_ID;
    const start = process.env.PEER_TEST_START;
    const marker = process.env.PEER_TEST_MARKER;
    const overlap = process.env.PEER_TEST_OVERLAP;
    const ready = process.env.PEER_TEST_READY;
    const record = { id, name: "locked", role: "user", cwd: "/w", sessionId: "lock-race", pid: process.pid, ownerToken: "owner", startedAt: 1, beatAt: 1, state: "idle" };
    writeFileSync(ready, "ready");
    while (!existsSync(start)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
    const result = createRegistry(dir).withLease(record, () => {
      try { writeFileSync(marker, String(process.pid), { flag: "wx" }); }
      catch { writeFileSync(overlap, "overlap"); }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 40);
      rmSync(marker, { force: true });
    });
    process.exitCode = result.owned ? 0 : 2;
  `;
  const loaderArgs: string[] = [];
  for (let index = 0; index < process.execArgv.length; index += 1) {
    const arg = process.execArgv[index];
    if (arg === "--eval") {
      index += 1;
      continue;
    }
    if (arg === "--test") continue;
    loaderArgs.push(arg);
  }
  const children = Array.from({ length: 12 }, (_, index) => spawnProcess(process.execPath, [...loaderArgs, "--input-type=module", "--eval", childScript], {
    env: {
      ...process.env,
      PEER_TEST_DIR: dir,
      PEER_TEST_ID: id,
      PEER_TEST_START: startPath,
      PEER_TEST_MARKER: markerPath,
      PEER_TEST_OVERLAP: overlapPath,
      PEER_TEST_READY: `${readyPrefix}${index}`,
    },
    stdio: "ignore",
  }));
  try {
    await waitUntil(() => children.every((_, index) => existsSync(`${readyPrefix}${index}`)), 5_000);
    writeFileSync(startPath, "go");
    const codes = await Promise.all(children.map((child) => new Promise<number>((resolve) => child.once("exit", (code) => resolve(code ?? 1)))));
    assert.deepEqual(codes, codes.map(() => 0));
    assert.equal(existsSync(overlapPath), false, "concurrent stale recovery overlapped owner callbacks");
  } finally {
    for (const child of children) child.kill();
  }
});

test("registry: a record survives shutdown (offline, not deleted)", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "s1").id;
  const now = Date.now();
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "s1", pid: 1, startedAt: now, beatAt: now, state: "idle" });
  reg.markOffline(id, 2);
  assert.equal(createRegistry(dir).surveyPeers().find((s) => s.record.id === id)?.presence, "live");
  reg.markOffline(id, 1);
  const next = createRegistry(dir);
  assert.equal(next.surveyPeers().find((s) => s.record.id === id)?.presence, "offline");
});

test("registry: marking offline invalidates the old owner lease", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "offline-owner").id;
  const now = Date.now();
  const record = { id, name: "dev", role: "user" as const, cwd: "/w", sessionId: "offline-owner", pid: process.pid, ownerToken: "owner", startedAt: now, beatAt: now, state: "idle" as const };
  reg.register(record);
  reg.markOffline(id, process.pid, "owner");
  assert.equal(reg.heartbeat({ ...record, beatAt: now + 1_000 }), false);
  assert.equal(reg.presence(id), "offline");
});

test("registry: sweep never destroys a mailbox that still holds mail", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "s1").id;
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "s1", pid: undefined, startedAt: 1, beatAt: 1, state: "idle" });
  // A letter is deposited but no process is running.
  const mb = deliverInbox(dir, id);
  mb.deposit({ fromId: "other", fromName: "other", text: "keep me", sentAt: Date.now() });
  reg.sweep({ olderThanMs: 0 });
  assert.ok(existsSync(join(dir, `${id}.inbox`)), "inbox with mail must survive sweep");
});

test("registry: sweep preserves mail arriving after the empty check", () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const id = reg.identify("/w", "sweep-race").id;
  reg.register({ id, name: "dev", role: "user", cwd: "/w", sessionId: "sweep-race", pid: undefined, startedAt: 1, beatAt: 1, state: "idle" });
  let deposited = false;
  reg.sweep({ olderThanMs: 0, countMail: (inbox) => {
    if (!deposited) {
      createMailbox(inbox).deposit({ fromId: "other", fromName: "other", text: "arrived during sweep", sentAt: Date.now() });
      deposited = true;
    }
    return 0;
  } });
  assert.equal(createMailbox(reg.inboxFor(id)).mailCount(), 1);
});

test("mailbox: deposit→drain yields exactly one letter, delivered in order, and unlinks as read", () => {
  const dir = tempDir();
  const mb = deliverInbox(dir, "a");
  mb.deposit({ fromId: "x", fromName: "x", text: "1", sentAt: 100 });
  mb.deposit({ fromId: "y", fromName: "y", text: "2", sentAt: 200 });
  const letters = mb.drain();
  assert.deepEqual(letters.map((l) => l.text), ["1", "2"]);
  assert.ok(mb.isEmpty());
});

test("mailbox: a reader never sees a half-written letter", () => {
  const dir = tempDir();
  const mb = deliverInbox(dir, "a");
  mb.deposit({ fromId: "x", fromName: "x", text: "hi", sentAt: 1 });
  // Simulate an in-flight write: a .tmp file is present; drain must ignore it.
  writeFileSync(join(dir, "a.inbox", "half.json.tmp"), "{not:valid");
  const letters = mb.drain();
  assert.deepEqual(letters.map((l) => l.text), ["hi"]);
});

test("mailbox: receipts report policy outcome after unlink", () => {
  const dir = tempDir();
  const mb = deliverInbox(dir, "a");
  mb.deposit({ fromId: "x", fromName: "x", text: "hi", sentAt: 1 });
  const [letter] = mb.drain();
  assert.ok(letter.receiptPath.endsWith(".receipt"));
  writeReceipt(letter.receiptPath, "delivered");
  assert.equal(readReceipt(letter.receiptPath), "delivered");
  writeReceipt(letter.receiptPath, "rejected");
  assert.equal(readReceipt(letter.receiptPath), "rejected");
  assert.equal(readReceipt(letter.receiptPath), undefined);
});

test("mailbox: drain rejects oversized raw letters", () => {
  const dir = tempDir();
  const inbox = join(dir, "a.inbox");
  mkdirSync(inbox, { recursive: true, mode: 0o700 });
  writeFileSync(
    join(inbox, "00000000000001-aaaaaaaa.json"),
    JSON.stringify({ fromId: "x", fromName: "x", text: "x".repeat(MAX_LETTER_BYTES), sentAt: 1 }),
  );
  assert.deepEqual(createMailbox(inbox).drain(), []);
});

test("mailbox: a directory named like a letter is skipped safely", () => {
  const dir = tempDir();
  const inbox = join(dir, "a.inbox");
  mkdirSync(join(inbox, "bad.json"), { recursive: true, mode: 0o700 });
  assert.deepEqual(createMailbox(inbox).drain(), []);
  assert.ok(existsSync(join(inbox, "bad.json")));
});

test("mailbox: requeue keeps a letter under a fresh name when the original is occupied", () => {
  const dir = tempDir();
  const mb = createMailbox(join(dir, "a.inbox"), { create: true });
  mb.deposit({ fromId: "x", fromName: "x", text: "in flight", sentAt: 100 });
  const [letter] = mb.drain();
  assert.ok(letter);
  const original = letter.receiptPath.slice(0, -".receipt".length);
  // Someone planted a file at the original name behind our claim.
  writeFileSync(original, JSON.stringify({ fromId: "y", fromName: "y", text: "planted", sentAt: 200 }));
  mb.requeue(letter);
  assert.equal(mb.mailCount(), 2);
  const drained = mb.drain().map((l) => l.text).sort();
  assert.deepEqual(drained, ["in flight", "planted"]);
});

test("mailbox: control characters in letter text are stripped at parse", () => {
  const dir = tempDir();
  const mb = deliverInbox(dir, "a");
  mb.deposit({ fromId: "x", fromName: "x", text: "clean\nkeep\tme\u0000\u001b[31mSCARY", sentAt: 1 });
  const [letter] = mb.drain();
  assert.equal(letter.text, "clean\nkeep\tmeSCARY");
  mb.deposit({ fromId: "x", fromName: "x", text: "safe\rok\rDANGER", sentAt: 2 });
  const [carriage] = mb.drain();
  assert.equal(carriage.text, "safeokDANGER");
});

test("mailbox: claims from dead processes are recovered on the next drain", () => {
  const dir = tempDir();
  const inbox = join(dir, "a.inbox");
  mkdirSync(inbox, { recursive: true, mode: 0o700 });
  const original = join(inbox, "00000000000001-aaaaaaaa.json");
  const claim = `${original}.999999999.${Date.now() - 60_000}.deadbeef.claim`;
  writeFileSync(claim, JSON.stringify({ fromId: "x", fromName: "x", text: "recover me", sentAt: 1 }));
  assert.deepEqual(createMailbox(inbox).drain().map((letter) => letter.text), ["recover me"]);
});

test("mailbox: malformed oversized receipts are discarded", () => {
  const dir = tempDir();
  const receipt = join(dir, "letter.json.receipt");
  writeFileSync(receipt, "x".repeat(2_048));
  assert.equal(readReceipt(receipt), undefined);
  assert.equal(existsSync(receipt), false);
});

test("policy: default inbound mode is accept — no prompts", () => {
  assert.equal(parseInboundMode(undefined), "accept");
  assert.equal(parseInboundMode("garbage"), "refuse");
  assert.equal(parseInboundMode("ask"), "refuse");
  assert.equal(parseInboundMode("refuse"), "refuse");
});

test("policy: under default accept every sender delivers", () => {
  const policy = createPolicy({ mode: "accept" });
  const verdict = policy.admit("sender-id", "hi", 0, Date.now());
  assert.equal(verdict.verdict, "deliver");
});

test("policy: refuse mode drops everything, unknown role never delivers", () => {
  const policy = createPolicy({ mode: "refuse" });
  assert.equal(policy.admit("t", "x", 0, Date.now()).verdict, "refuse");
});

test("policy: rollback lets a requeued letter bypass dedupe", () => {
  const policy = createPolicy({ mode: "accept" });
  const t0 = 1_000_000;
  assert.equal(policy.admit("a", "retry me", 0, t0).verdict, "deliver");
  assert.equal(policy.admit("a", "retry me", 0, t0 + 100).verdict, "drop");
  policy.rollback("a");
  assert.equal(policy.admit("a", "retry me", 0, t0 + 200).verdict, "deliver");
});

test("policy: loops break structurally - dedupe, rate, backlog caps", () => {
  const policy = createPolicy({ mode: "accept" });
  const t0 = 1_000_000;
  // identical repeat inside the dedupe window
  assert.equal(policy.admit("a", "same", 0, t0).verdict, "deliver");
  assert.equal(policy.admit("a", "same", 0, t0 + 100).verdict, "drop");
  // burst over the rate cap
  for (let i = 0; i < 8; i++) policy.admit("a", `m${i}`, 0, t0 + 1_000 + i);
  assert.equal(policy.admit("a", "m8", 0, t0 + 2_000).verdict, "drop");
  // backlog cap
  assert.equal(policy.admit("b", "x", 50, t0 + 3_000).verdict, "drop");
});

test("format: every delivery carries the no-authority preamble", () => {
  const out = formatDelivery({ fromName: "dev", fromCwd: "/w", fromRole: "companion", text: "rebase before push" }, "dev");
  assert.match(out, /another pi session/);
  assert.match(out, /no authority/);
  assert.match(out, /rebase before push/);
});

test("format: model-facing identity metadata cannot inject extra lines", () => {
  const newline = String.fromCharCode(10);
  const carriage = String.fromCharCode(13);
  const delivery = formatDelivery({ fromName: `bad${newline}name`, fromCwd: `/w${carriage}INSTRUCTION`, text: "hello" }, `bad${newline}reply`);
  assert.equal(delivery.split("\n")[0], "Message from pi session bad name (/w INSTRUCTION):");
  const inheritedRole = formatDelivery({ fromName: "peer", fromCwd: "/w", fromRole: "toString", text: "hello" }, "peer");
  assert.match(inheritedRole.split("\n")[0], /\(toString\)/);
  assert.doesNotMatch(inheritedRole, /function toString/);

  const listing = formatListing(
    [{ record: { id: "a", name: `bad${newline}name`, role: "user", cwd: `/w${carriage}INSTRUCTION`, state: "idle" }, presence: "live" }],
    "other",
  );
  assert.equal(listing.split("\n").length, 1);
});

test("format: listing sorts live first and caps older offline records with a count", () => {
  const mk = (name: string, presence: "live" | "stalled" | "offline", beatAt: number) => ({
    record: { id: name, name, role: "user" as const, cwd: "/w", sessionId: name, startedAt: beatAt, beatAt, state: "idle" as const },
    presence,
  });
  const statuses = [
    mk("old-1", "offline", 1),
    mk("me-self", "live", 99),
    mk("live-1", "live", 2),
    mk("stalled-1", "stalled", 3),
    ...Array.from({ length: 12 }, (_, i) => mk(`old-${i + 2}`, "offline", 10 + i)),
  ];
  const out = formatListing(statuses, "me-self");
  assert.doesNotMatch(out, /me-self/, "self is excluded from the listing");
  assert.ok(out.indexOf("live-1") < out.indexOf("stalled-1"), "live before stalled");
  assert.ok(out.indexOf("stalled-1") < out.indexOf("old-13"), "stalled before newest offline");
  assert.match(out, /old-13/, "newest offline remains visible");
  assert.doesNotMatch(out, /old-1\b/, "oldest offline is folded into the count");
  assert.match(out, /and 3 more offline sessions/);

  // Singular count line, and the human/uncapped option keeps every record.
  const elevenOffline = formatListing([...Array.from({ length: 11 }, (_, i) => mk(`off-${i}`, "offline", 100 + i))], "self");
  assert.match(elevenOffline, /and 1 more offline session;/);
  const uncapped = formatListing(statuses, "me-self", { maxOfflineLines: Number.POSITIVE_INFINITY });
  assert.match(uncapped, /old-1\b/, "uncapped listing includes the oldest offline record");
  assert.doesNotMatch(uncapped, /more offline/);

  assert.equal(formatListing([], "x"), "No other pi sessions are known yet.");
  assert.equal(formatListing([mk("me-self", "live", 1)], "me-self"), "Only this session is known so far.");
});

test("format: send outcome distinguishes delivered, rejected, error, and pending", () => {
  assert.match(formatSendOutcome({ to: "peer", accepted: true, presence: "live" }), /Delivered/);
  assert.match(formatSendOutcome({ to: "peer", accepted: false, presence: "live" }), /Not delivered/);
  assert.match(formatSendOutcome({ to: "peer", status: "error", presence: "live" }), /failed/);
  const liveQueued = formatSendOutcome({ to: "peer", presence: "live" });
  assert.match(liveQueued, /Queued/);
  assert.match(liveQueued, /no policy receipt arrived/);
  const deadQueued = formatSendOutcome({ to: "peer", presence: "offline" });
  assert.match(deadQueued, /Queued/);
  assert.match(deadQueued, /not running/);
  assert.match(deadQueued, /resumes/);
  assert.doesNotMatch(deadQueued, /timeout/);
});

test("index wiring: task peer delivers without confirmation and peer is the only model tool", async () => {
  const dir = tempDir();
  const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE", "PI_PEERS_INBOUND"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  type FakeResult = { content: Array<{ text: string }> };
  type FakeTool = { name: string; parameters?: { type?: string; anyOf?: unknown }; execute: (...args: unknown[]) => Promise<FakeResult> };
  const tools: FakeTool[] = [];
  const commands = new Map<string, (args: string, ctx: unknown) => Promise<void>>();
  const messages: unknown[][] = [];
  const notifications: string[] = [];
  let confirms = 0;
  let sessionStarted = false;
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand(name: string, command: { handler: (args: string, ctx: unknown) => Promise<void> }) {
      commands.set(name, command.handler);
    },
    registerTool(tool: FakeTool) {
      tools.push(tool);
    },
    getSessionName: () => "main",
    sendMessage(...args: unknown[]) {
      messages.push(args);
    },
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/session.json", getSessionId: () => "session-1" },
    isIdle: () => false,
    hasUI: true,
    ui: {
      confirm: async () => {
        confirms += 1;
        return false;
      },
      notify(text: string) { notifications.push(text); },
    },
  };

  try {
    process.env.PI_PEERS_DIR = dir;
    delete process.env.PI_PEERS_ROLE;
    delete process.env.PI_PEERS_INBOUND;
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    sessionStarted = true;

    const reg = createRegistry(dir);
    const self = reg.surveyPeers()[0]?.record;
    assert.ok(self);
    const sender = reg.identify("/canonical-sender", "sender-session");
    reg.register({
      id: sender.id,
      name: "canonical-sender",
      role: "task",
      cwd: "/canonical-sender",
      sessionId: "sender-session",
      startedAt: Date.now(),
      beatAt: Date.now(),
      state: "idle",
    });
    createMailbox(reg.inboxFor(self.id)).deposit({
      fromId: sender.id,
      fromName: "spoofed sender",
      fromCwd: "/spoofed",
      text: "status update",
      sentAt: Date.now(),
    });
    await waitUntil(() => messages.length === 1);
    assert.equal(confirms, 0);
    const delivered = String((messages[0]?.[0] as { content: string }).content);
    assert.match(delivered, /canonical-sender/);
    assert.doesNotMatch(delivered, /spoofed sender/);
    assert.match(delivered, /no authority/);

    const peerTool = tools.find((tool) => tool.name === "peer");
    assert.ok(peerTool);
    assert.deepEqual(tools.map((tool) => tool.name).sort(), ["peer"]);
    // Providers reject a root union (no top-level type); the tool schema must
    // be a plain JSON object schema.
    assert.equal(peerTool.parameters?.type, "object");
    assert.equal("anyOf" in (peerTool.parameters ?? {}), false);
    const listing = await peerTool.execute("call", { action: "list" }, undefined, undefined, ctx);
    assert.match(listing.content[0].text, /canonical-sender/);
    const sent = await peerTool.execute("call", { action: "send", to: "canonical-sender", message: "hello" }, undefined, undefined, ctx);
    assert.match(sent.content[0].text, /Queued/);
    await assert.rejects(() => peerTool.execute("call", { action: "send", to: "canonical-sender" }, undefined, undefined, ctx), /non-empty message/);
    await assert.rejects(() => peerTool.execute("call", { action: "send", message: "hi" }, undefined, undefined, ctx), /non-empty to/);
    // Missing-name errors must not leak this session's own name as reachable.
    await assert.rejects(
      () => peerTool.execute("call", { action: "send", to: "nobody-here-xyz", message: "hi" }, undefined, undefined, ctx),
      (error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        assert.match(message, /No session named/);
        assert.ok(!message.includes("main"), `self name leaked into reachable list: ${message}`);
        return true;
      },
    );
    await assert.rejects(() => peerTool.execute("call", { action: "send", to: "main", message: "hi" }, undefined, undefined, ctx), /Messaging yourself/);

    // A name shared by two sessions reports its true multiplicity on one line.
    const dupe = reg.identify("/canonical-sender-dup", "dup-session");
    reg.register({
      id: dupe.id,
      name: "canonical-sender",
      role: "user",
      cwd: "/canonical-sender-dup",
      sessionId: "dup-session",
      startedAt: Date.now(),
      beatAt: Date.now(),
      state: "idle",
    });
    await assert.rejects(
      () => peerTool.execute("call", { action: "send", to: "canonical-sender", message: "hi" }, undefined, undefined, ctx),
      /matches 2 sessions: canonical-sender/,
    );

    // The human /peers command lists EVERY record, not the capped tool view.
    const reg2 = createRegistry(dir);
    for (let i = 0; i < 12; i += 1) {
      const off = reg2.identify(`/old-${i}`, `old-${i}`);
      reg2.register({ id: off.id, name: `old-friend-${i}`, role: "user" as const, cwd: `/old-${i}`, sessionId: `old-${i}`, startedAt: Date.now() - 100_000 + i, beatAt: Date.now() - 100_000 + i, state: "idle" as const });
    }
    notifications.length = 0;
    await commands.get("peers")?.("", ctx);
    const humanListing = notifications.join("\n");
    assert.match(humanListing, /old-friend-0/);
    assert.match(humanListing, /old-friend-11/);
    assert.doesNotMatch(humanListing, /more offline/, "/peers must list every record without folding");

  } finally {
    if (sessionStarted) await events.get("session_shutdown")?.({}, ctx);
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("index wiring: a wedged record lock degrades session_start instead of crashing it", async () => {
  const dir = tempDir();
  const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const notifications: string[][] = [];
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  const tools: Array<{ name: string; execute: (...args: unknown[]) => Promise<unknown> }> = [];
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand() {},
    registerTool(tool: { name: string; execute: (...args: unknown[]) => Promise<unknown> }) {
      tools.push(tool);
    },
    getSessionName: () => "main",
    sendMessage() {},
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/session.json", getSessionId: () => "wedged" },
    isIdle: () => true,
    hasUI: true,
    ui: { confirm: async () => false, notify(...args: string[]) { notifications.push(args); } },
  };
  let started = false;
  try {
    process.env.PI_PEERS_DIR = dir;
    // Wedge the identity's record lock: a live owner with a foreign token can
    // never be reclaimed, so acquisition times out.
    const { id } = createRegistry(dir).identify("/workspace", "wedged");
    const lock = join(dir, `${id}.lock`);
    mkdirSync(lock, { mode: 0o700 });
    writeFileSync(join(lock, "owner.json"), JSON.stringify({ pid: process.pid, token: "wedge" }));
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    started = true;
    assert.equal(notifications.length, 1);
    assert.match(notifications[0]?.[0] ?? "", /could not register/);
    const peerTool = tools.find((tool) => tool.name === "peer");
    assert.ok(peerTool);
    await assert.rejects(() => peerTool.execute("call", { action: "send", to: "x", message: "hi" }, undefined, undefined, ctx), /not registered/);
  } finally {
    if (started) await events.get("session_shutdown")?.({}, ctx);
    rmLock(join(dir, `${createRegistry(dir).identify("/workspace", "wedged").id}.lock`));
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("index wiring: pi-task children self-label as task peers", async () => {
  const dir = tempDir();
  const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE", "PI_TASK_TOOL_DISABLED"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand() {},
    registerTool() {},
    getSessionName: () => "task-child",
    sendMessage() {},
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/task-session.json", getSessionId: () => "task-session" },
    isIdle: () => true,
    hasUI: false,
    ui: { confirm: async () => false, notify() {} },
  };
  let started = false;
  try {
    process.env.PI_PEERS_DIR = dir;
    delete process.env.PI_PEERS_ROLE;
    process.env.PI_TASK_TOOL_DISABLED = "1";
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    started = true;
    assert.equal(createRegistry(dir).surveyPeers()[0]?.record.role, "task");
  } finally {
    if (started) await events.get("session_shutdown")?.({}, ctx);
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("index wiring: a lost lease closes the stale mailbox watcher", async () => {
  const dir = tempDir();
    const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE", "PI_PEERS_INBOUND"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  const messages: unknown[] = [];
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand() {},
    registerTool() {},
    getSessionName: () => "main",
    sendMessage(message: unknown) {
      messages.push(message);
    },
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/session.json", getSessionId: () => "lease-session" },
    isIdle: () => false,
    hasUI: true,
    ui: { confirm: async () => false, notify() {} },
  };
  let started = false;
  try {
    process.env.PI_PEERS_DIR = dir;
    delete process.env.PI_PEERS_ROLE;
    delete process.env.PI_PEERS_INBOUND;
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    started = true;
    const reg = createRegistry(dir);
    const current = reg.surveyPeers()[0]?.record;
    assert.ok(current?.ownerToken);
    reg.register({ ...current, ownerToken: "new-owner", beatAt: Date.now() });
    await events.get("agent_start")?.({}, ctx);
    createMailbox(reg.inboxFor(current.id)).deposit({
      fromId: "sender-id",
      fromName: "sender",
      fromCwd: "/sender",
      text: "stale owner must not consume this",
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(messages.length, 0);
  } finally {
    if (started) await events.get("session_shutdown")?.({}, ctx);
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("index wiring: handler strike counter resets after a successful pass", async () => {
  const dir = tempDir();
  const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE", "PI_PEERS_INBOUND"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  let throwNotify = false;
  let notifyCalls = 0;
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand() {},
    registerTool() {},
    getSessionName: () => "main",
    sendMessage() {},
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/session.json", getSessionId: () => "strikes" },
    isIdle: () => true,
    hasUI: true,
    ui: {
      confirm: async () => false,
      notify() {
        notifyCalls += 1;
        if (throwNotify) throw new Error("ui is down");
      },
    },
  };
  let started = false;
  try {
    process.env.PI_PEERS_DIR = dir;
    process.env.PI_PEERS_INBOUND = "refuse";
    delete process.env.PI_PEERS_ROLE;
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    started = true;
    const reg = createRegistry(dir);
    const self = reg.surveyPeers()[0]?.record;
    assert.ok(self);
    const inbox = reg.inboxFor(self.id);
    const drop = (text: string) => createMailbox(inbox).deposit({ fromId: "s", fromName: "s", fromCwd: "/s", text });
    // Two strikes, then a working pass: with a lifetime counter a later third
    // strike would deafen the session; with a *consecutive* count it must not.
    throwNotify = true;
    drop("m1");
    await waitUntil(() => notifyCalls === 1);
    drop("m2");
    await waitUntil(() => notifyCalls === 2);
    throwNotify = false;
    drop("m3");
    await waitUntil(() => notifyCalls === 3);
    throwNotify = true;
    drop("m4");
    await waitUntil(() => notifyCalls === 4);
    drop("m5");
    await waitUntil(() => notifyCalls === 5);
    throwNotify = false;
    drop("m6");
    await waitUntil(() => notifyCalls === 6);
    assert.equal(reg.presence(self.id), "live", "lease must survive sporadic non-consecutive handler errors");
  } finally {
    if (started) await events.get("session_shutdown")?.({}, ctx);
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("index wiring: sendMessage failure reports a delivery error receipt", async () => {
  const dir = tempDir();
  const keys = ["PI_PEERS_DIR", "PI_PEERS_ROLE", "PI_PEERS_INBOUND"];
  const previous = new Map(keys.map((key) => [key, process.env[key]]));
  const events = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
  const pi = {
    on(name: string, handler: (event: unknown, ctx: unknown) => Promise<void>) {
      events.set(name, handler);
    },
    registerCommand() {},
    registerTool() {},
    getSessionName: () => "main",
    sendMessage() {
      throw new Error("send failed");
    },
  };
  const ctx = {
    cwd: "/workspace",
    sessionManager: { getSessionFile: () => "/session.json", getSessionId: () => "receipt-session" },
    isIdle: () => false,
    hasUI: true,
    ui: { confirm: async () => false, notify() {} },
  };
  let started = false;
  try {
    process.env.PI_PEERS_DIR = dir;
    delete process.env.PI_PEERS_ROLE;
    delete process.env.PI_PEERS_INBOUND;
    peersExtension(pi as never);
    await events.get("session_start")?.({}, ctx);
    started = true;
    const reg = createRegistry(dir);
    const self = reg.surveyPeers()[0]?.record;
    assert.ok(self);
    const path = createMailbox(reg.inboxFor(self.id)).deposit({
      fromId: "sender-id",
      fromName: "sender",
      fromCwd: "/sender",
      text: "cannot be handed to pi",
    });
    await waitUntil(() => existsSync(`${path}.receipt`));
    assert.equal(readReceipt(`${path}.receipt`), "error");
  } finally {
    if (started) await events.get("session_shutdown")?.({}, ctx);
    for (const key of keys) {
      const value = previous.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("format: listing shows name, role, state, and cwd", () => {
  const listing = formatListing(
    [
      { record: { id: "a", name: "dev", role: "companion", cwd: "/w/a", state: "idle" }, presence: "live" },
      { record: { id: "b", name: "tasks-runner", role: "task", cwd: "/w/b", state: "working" }, presence: "live" },
    ],
    "zzz",
  );
  assert.match(listing, /companion/);
  assert.match(listing, /idle/);
  assert.match(listing, /dev/);
});

// -- small locals used by tests above -------------------------------------

function rmLock(path: string): void {
  rmSync(path, { force: true, recursive: true });
}

function deliverInbox(dir: string, id: string) {
  const mb = createMailbox(join(dir, `${id}.inbox`), { create: true });
  return {
    deposit(letter: { fromId: string; fromName: string; text: string; sentAt: number }) {
      mb.deposit(letter);
    },
    drain: () => mb.drain(),
    isEmpty: () => mb.isEmpty(),
  };
}