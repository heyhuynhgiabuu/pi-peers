/**
 * The registry: who exists, where, what role they play, and whether anyone is home.
 *
 * An address belongs to a conversation, not to a process: it is a hash of the
 * working directory and pi's session id, so the same session resumed tomorrow
 * answers to the same address, and two sessions open on one directory never
 * share an inbox.
 *
 * Records outlive the process that wrote them. Shutting down marks a session
 * offline; it does not remove it. That is what lets mail wait for a session
 * that is not running, and it is why nothing here deletes another peer's
 * inbox as a side effect of reading the directory.
 *
 * This module has no pi dependency and is testable standalone.
 */
import { createHash, randomBytes } from "node:crypto";
import { closeSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, renameSync, rmSync, rmdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

/** What a session claims to be. "companion" is a corner partner, "task" a pi-task subagent. */
export type PeerRole = "user" | "companion" | "task";

export type PeerState = "idle" | "working";

export interface PeerRecord {
  /** Mailbox address: a hash of the working directory and the pi session id. */
  id: string;
  name: string;
  role: PeerRole;
  cwd: string;
  sessionId: string;
  sessionFile?: string;
  /** Absent once the owner has shut down cleanly; present means it claimed to be running. */
  pid?: number;
  /** Per-process lease token; heartbeats may only refresh their own record. */
  ownerToken?: string;
  startedAt: number;
  beatAt: number;
  state: PeerState;
}

export type Presence = "live" | "stalled" | "offline";

export interface PeerStatus {
  record: PeerRecord;
  presence: Presence;
}

export const HEARTBEAT_MS = 10_000;
export const STALE_AFTER_MS = 45_000;
/** An empty mailbox of a resumable session is kept this long before sweeping. */
export const MAIL_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const PEER_ID_RE = /^[a-f0-9]{12}$/;
const MAX_RECORD_BYTES = 16 * 1024;
const MAX_LOCK_OWNER_BYTES = 256;
const RECORD_LOCK_TIMEOUT_MS = 2_000;
const RECORD_LOCK_RETRY_MS = 5;
/** A lock whose owner file was never written is a crash remnant past this age. */
const OWNERLESS_LOCK_GRACE_MS = RECORD_LOCK_TIMEOUT_MS;
/** Gate holders complete in microseconds; older than this they are crash remnants. */
const RECLAIM_STALE_MS = 15_000;

export function defaultPeersDir(): string {
  const configured = process.env.PI_PEERS_DIR?.trim();
  return resolve(configured || join(homedir(), ".pi", "agent", "peers"));
}

export function createRegistry(dir: string) {
  const ensureDir = () => mkdirSync(dir, { recursive: true, mode: 0o700 });

  const identify = (cwd: string, sessionId: string) => {
    const id = peerIdFor(cwd, sessionId);
    return { id, inboxDir: join(dir, `${id}.inbox`) };
  };

  const inboxFor = (id: string) => {
    if (!PEER_ID_RE.test(id)) throw new Error(`Invalid peer id: ${id}`);
    return join(dir, `${id}.inbox`);
  };

  const register = (record: PeerRecord): void => {
    if (peerIdFor(record.cwd, record.sessionId) !== record.id) throw new Error(`Peer id does not match cwd/session: ${record.id}`);
    withRecordLock(dir, record.id, () => {
      ensureDir();
      mkdirSync(inboxFor(record.id), { recursive: true, mode: 0o700 });
      writeRecord(dir, record);
    });
  };

  const markOffline = (id: string, expectedPid?: number, expectedOwnerToken?: string): void => {
    inboxFor(id);
    withRecordLock(dir, id, () => {
      const record = readRecord(dir, id);
      if (
        !record ||
        (expectedPid !== undefined && record.pid !== expectedPid) ||
        (expectedOwnerToken !== undefined && record.ownerToken !== expectedOwnerToken)
      ) return;
      const { pid: _pid, ownerToken: _ownerToken, ...offline } = record;
      writeRecord(dir, { ...offline, state: "idle" });
    });
  };

  const owns = (record: PeerRecord): boolean => {
    if (!PEER_ID_RE.test(record.id) || !record.ownerToken || peerIdFor(record.cwd, record.sessionId) !== record.id) return false;
    return readRecord(dir, record.id)?.ownerToken === record.ownerToken;
  };

  // Lock errors propagate: transient contention is NOT ownership loss, and
  // callers must keep their lease rather than go permanently deaf.
  const withLease = <T>(record: PeerRecord, fn: () => T): { owned: true; value: T } | { owned: false } => {
    if (!PEER_ID_RE.test(record.id) || !record.ownerToken || peerIdFor(record.cwd, record.sessionId) !== record.id) return { owned: false };
    return withRecordLock(dir, record.id, () => {
      const current = readRecord(dir, record.id);
      if (current?.ownerToken !== record.ownerToken) return { owned: false };
      return { owned: true, value: fn() };
    });
  };

  const heartbeat = (record: PeerRecord): boolean => {
    if (!PEER_ID_RE.test(record.id) || peerIdFor(record.cwd, record.sessionId) !== record.id) return false;
    return withRecordLock(dir, record.id, () => {
      const current = readRecord(dir, record.id);
      if (!record.ownerToken || current?.ownerToken !== record.ownerToken) return false;
      ensureDir();
      mkdirSync(inboxFor(record.id), { recursive: true, mode: 0o700 });
      writeRecord(dir, record);
      return true;
    });
  };

  const removeRecord = (id: string): void => {
    const inbox = inboxFor(id);
    withRecordLock(dir, id, () => {
      rmSync(join(dir, `${id}.json`), { force: true });
      rmSync(inbox, { force: true, recursive: true });
    });
  };

  /**
   * live = process alive and beating; stalled = alive but beat gone stale;
   * offline = nobody. A pid whose process is dead decays to offline (pid is
   * advisory under the same-user model and can in theory be recycled).
   */
  const presence = (id: string, now = Date.now()): Presence => {
    const record = readRecord(dir, id);
    if (!record || record.pid === undefined || !processIsAlive(record.pid)) return "offline";
    if (now - record.beatAt > STALE_AFTER_MS) return "stalled";
    return "live";
  };

  const surveyPeers = (now = Date.now()): PeerStatus[] => {
    ensureDir();
    return readdirSync(dir)
      .filter((n) => n.endsWith(".json"))
      .map((n) => readRecord(dir, n.slice(0, -5)))
      .filter((r): r is PeerRecord => Boolean(r))
      .map((record) => ({ record, presence: presence(record.id, now) }));
  };

  /**
   * A sweep never destroys undelivered mail. A running session is never
   * touched. Only an empty mailbox of a session that cannot be resumed is
   * discarded promptly; a resumable one gets the retention window, because a
   * session file may simply not have been opened yet.
   */
  const sweep = (opts: { olderThanMs?: number; countMail?: (inbox: string) => number } = {}): void => {
    const olderThanMs = opts.olderThanMs ?? MAIL_RETENTION_MS;
    const mailCount = opts.countMail ?? defaultMailCount;
    const now = Date.now();
    for (const status of surveyPeers(now)) {
      const { record } = status;
      const inbox = inboxFor(record.id);
      try {
        withRecordLock(dir, record.id, () => {
          const current = readRecord(dir, record.id);
          if (!current || presence(current.id, now) !== "offline") return;
          if (mailCount(inbox) > 0) return; // mail outranks tidiness, always
          const unresumable = !current.sessionFile;
          if (!unresumable && now - current.beatAt <= olderThanMs) return;
          // rmdir is intentionally non-recursive: if a sender deposits after
          // the count above, the directory is no longer empty and deletion
          // fails instead of destroying that new letter.
          try {
            rmdirSync(inbox);
          } catch {
            // A concurrent deposit or a missing inbox is harmless.
          }
        });
      } catch {
        // A concurrent registration or lock failure is harmless.
      }
    }
  };

  return { identify, inboxFor, register, owns, withLease, heartbeat, markOffline, removeRecord, presence, surveyPeers, sweep, dir };
}

export type Registry = ReturnType<typeof createRegistry>;

export function deriveName(cwd: string): string {
  const base = cwd.split("/").filter(Boolean).pop() ?? "session";
  const safe = base.replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/^-+|-+$/g, "") || "session";
  return `${safe.slice(0, 42)}-${randomBytes(2).toString("hex")}`;
}

function peerIdFor(cwd: string, sessionId: string): string {
  return createHash("sha256").update(`${cwd}\0${sessionId}`).digest("hex").slice(0, 12);
}

function readRecord(dir: string, id: string): PeerRecord | undefined {
  if (!PEER_ID_RE.test(id)) return undefined;
  const raw = readBoundedFile(join(dir, `${id}.json`), MAX_RECORD_BYTES);
  if (raw === undefined) return undefined;
  try {
    const v = JSON.parse(raw) as Partial<PeerRecord>;
    if (typeof v.id !== "string" || v.id !== id || !PEER_ID_RE.test(v.id) || typeof v.name !== "string") return undefined;
    if (typeof v.cwd !== "string" || typeof v.sessionId !== "string" || peerIdFor(v.cwd, v.sessionId) !== id) return undefined;
    const ownerToken = typeof v.ownerToken === "string" && v.ownerToken.length <= 128 ? v.ownerToken : undefined;
    return {
      id: v.id,
      name: v.name,
      role: v.role === "companion" || v.role === "task" ? v.role : "user",
      cwd: v.cwd,
      sessionId: v.sessionId,
      sessionFile: typeof v.sessionFile === "string" ? v.sessionFile : undefined,
      pid: typeof v.pid === "number" ? v.pid : undefined,
      ...(ownerToken ? { ownerToken } : {}),
      startedAt: typeof v.startedAt === "number" ? v.startedAt : 0,
      beatAt: typeof v.beatAt === "number" ? v.beatAt : 0,
      state: v.state === "working" ? "working" : "idle",
    };
  } catch {
    return undefined;
  }
}

function readBoundedFile(path: string, maxBytes: number): string | undefined {
  let fd: number | undefined;
  try {
    if (!lstatSync(path).isFile()) return undefined;
    fd = openSync(path, "r");
    const buffer = Buffer.allocUnsafe(maxBytes + 1);
    const bytes = readSync(fd, buffer, 0, buffer.length, 0);
    return bytes > maxBytes ? undefined : buffer.subarray(0, bytes).toString("utf8");
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function withRecordLock<T>(dir: string, id: string, fn: () => T): T {
  if (!PEER_ID_RE.test(id)) throw new Error(`Invalid peer id: ${id}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = join(dir, `${id}.lock`);
  const ownerPath = join(lock, "owner.json");
  const owner = { pid: process.pid, token: randomBytes(16).toString("hex") };
  const deadline = Date.now() + RECORD_LOCK_TIMEOUT_MS;
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  while (true) {
    let made = false;
    try {
      mkdirSync(lock, { mode: 0o700 });
      made = true;
      writeFileSync(ownerPath, `${JSON.stringify(owner)}\n`, { encoding: "utf8", mode: 0o600 });
      break;
    } catch (error) {
      if (made) rmSync(lock, { force: true, recursive: true });
      if (errorCode(error) !== "EEXIST") throw error;
      const existing = readLockOwner(ownerPath);
      // Dead-owner recovery, plus ownerless crash remnants (crash between
      // mkdir(lock) and writing owner.json) once they outlive their grace.
      const deadOwner = existing !== undefined && !processIsAlive(existing.pid);
      const ownerlessCrash = existing === undefined && (mtimeMs(lock) ?? 0) < Date.now() - OWNERLESS_LOCK_GRACE_MS;
      if (deadOwner || ownerlessCrash) {
        // Serialize stale recovery inside the contested directory. Once one
        // contender owns this gate, no other contender can remove the lock or
        // acquire it until the gate holder has moved the whole directory away.
        // Never steal by age: a paused live owner must retain the fence.
        const reclaim = join(lock, ".reclaim");
        try {
          mkdirSync(reclaim, { mode: 0o700 });
          writeFileSync(join(reclaim, "owner.json"), `${JSON.stringify({ pid: process.pid })}\n`, { encoding: "utf8", mode: 0o600 });
        } catch (recoveryGateError) {
          if (errorCode(recoveryGateError) === "ENOENT") continue;
          if (errorCode(recoveryGateError) !== "EEXIST") throw recoveryGateError;
          // A crashed gate holder wedges recovery forever; a dead gate owner
          // or a gate older than its generous cap is a crash remnant.
          const gateOwner = readLockOwner(join(reclaim, "owner.json"));
          const gateCrashed = (gateOwner !== undefined && !processIsAlive(gateOwner.pid)) || (gateOwner === undefined && (mtimeMs(reclaim) ?? 0) < Date.now() - RECLAIM_STALE_MS);
          if (gateCrashed) {
            rmSync(reclaim, { force: true, recursive: true });
            continue;
          }
          if (Date.now() >= deadline) throw new Error(`Timed out acquiring peer record lock: ${id}`);
          Atomics.wait(sleeper, 0, 0, RECORD_LOCK_RETRY_MS);
          continue;
        }
        const current = readLockOwner(ownerPath);
        const stillDead = existing !== undefined
          ? current !== undefined && current.pid === existing.pid && current.token === existing.token && !processIsAlive(current.pid)
          : current === undefined;
        if (!stillDead) {
          rmSync(reclaim, { force: true, recursive: true });
          continue;
        }
        const stale = `${lock}.stale.${process.pid}.${randomBytes(6).toString("hex")}`;
        try {
          renameSync(lock, stale);
        } catch (recoveryError) {
          if (errorCode(recoveryError) === "ENOENT") continue;
          rmSync(reclaim, { force: true, recursive: true });
          throw recoveryError;
        }
        rmSync(stale, { force: true, recursive: true });
        continue;
      }
      if (Date.now() >= deadline) throw new Error(`Timed out acquiring peer record lock: ${id}`);
      Atomics.wait(sleeper, 0, 0, RECORD_LOCK_RETRY_MS);
    }
  }
  try {
    return fn();
  } finally {
    const current = readLockOwner(ownerPath);
    if (current?.pid === owner.pid && current.token === owner.token) rmSync(lock, { force: true, recursive: true });
  }
}

/** stat that tolerates the reference vanishing mid-recovery-race. */
function mtimeMs(path: string): number | undefined {
  try {
    return statSync(path).mtimeMs;
  } catch {
    return undefined;
  }
}

function errorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null || !("code" in error)) return undefined;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

function readLockOwner(path: string): { pid: number; token: string } | undefined {
  const raw = readBoundedFile(path, MAX_LOCK_OWNER_BYTES);
  if (raw === undefined) return undefined;
  try {
    const parsed = JSON.parse(raw) as { pid?: unknown; token?: unknown };
    return typeof parsed.pid === "number" && Number.isInteger(parsed.pid) && parsed.pid > 0 && typeof parsed.token === "string" && parsed.token.length <= 128
      ? { pid: parsed.pid, token: parsed.token }
      : undefined;
  } catch {
    return undefined;
  }
}

function processIsAlive(pid: number): boolean {
  if (pid <= 0) return false; // kill(0) probes our own process group — never a peer
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return errorCode(error) === "EPERM";
  }
}

function writeRecord(dir: string, record: PeerRecord): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const target = join(dir, `${record.id}.json`);
  const temp = `${target}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(temp, `${JSON.stringify(record)}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(temp, target);
}

function defaultMailCount(inbox: string): number {
  try {
    return readdirSync(inbox).filter((n) => n.endsWith(".json")).length;
  } catch {
    return 0;
  }
}