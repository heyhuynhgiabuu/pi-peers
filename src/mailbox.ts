/**
 * The mailbox: delivery directory per session that anyone may write to and only
 * the owner reads from. Delivery is a file appearing; consumption is the receipt.
 *
 * No pi dependency; testable standalone.
 */
import { randomBytes } from "node:crypto";
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, rmSync, renameSync, watch as watchDir, writeFileSync } from "node:fs";
import type { FSWatcher } from "node:fs";
import { join } from "node:path";

export interface Letter {
  fromId: string;
  fromName: string;
  fromCwd: string;
  fromRole?: string;
  text: string;
  sentAt: number;
}

/** Internal metadata retained after a letter is unlinked so policy can acknowledge it. */
export interface ReceivedLetter extends Letter {
  receiptPath: string;
  claimPath: string;
}

export type ReceiptStatus = "delivered" | "rejected" | "error";
export const RECEIPT_SUFFIX = ".receipt";

/** Plain text only, capped at 32 KB. A message is a summary plus a path, not a payload. */
export const MAX_LETTER_BYTES = 32 * 1024;
const MAX_RECEIPT_BYTES = 1_024;
export const RECEIPT_TIMEOUT_MS = 1_500;
export const DRAIN_POLL_MS = 3_000;
const CLAIM_RECOVERY_GRACE_MS = 1_000;
const CLAIM_RE = /^(.+\.json)\.(\d+)\.(\d+)\.([a-f0-9]{8})\.claim$/;

function letterName(sentAt: number): string {
  // Time-ordered so a drain reads a burst in the order it was sent, and
  // random-suffixed so two senders in the same millisecond cannot collide.
  return `${sentAt.toString().padStart(14, "0")}-${randomBytes(4).toString("hex")}.json`;
}

export class LetterTooLargeError extends Error {
  constructor(textBytes: number, limitBytes: number) {
    super(`Message is ${textBytes} bytes; the limit is ${limitBytes}. Send a summary, or write the detail to a file and name the path.`);
    this.name = "LetterTooLargeError";
  }
}

function readBounded(path: string, maxBytes: number): string | undefined {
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

function discardFile(path: string): void {
  try {
    rmSync(path, { force: true });
  } catch {
    // A directory, symlink race, or concurrent removal is not a letter.
  }
}

function recoverClaims(dir: string, names: string[]): void {
  for (const name of names) {
    const match = CLAIM_RE.exec(name);
    if (!match) continue;
    const pid = Number(match[2]);
    const claimedAt = Number(match[3]);
    if (!Number.isSafeInteger(pid) || processIsAlive(pid) || Date.now() - claimedAt < CLAIM_RECOVERY_GRACE_MS) continue;
    const claimPath = join(dir, name);
    const originalPath = join(dir, match[1]);
    try {
      if (!lstatSync(claimPath).isFile()) continue;
      if (existsSync(originalPath)) discardFile(claimPath);
      else renameSync(claimPath, originalPath);
    } catch {
      // A concurrent drain or cleanup can safely win this recovery race.
    }
  }
}

function processIsAlive(pid: number): boolean {
  if (pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (typeof error !== "object" || error === null || !("code" in error)) return false;
    return (error as { code?: unknown }).code === "EPERM";
  }
}

function parseLetter(raw: string): Letter | undefined {
  if (Buffer.byteLength(raw, "utf8") > MAX_LETTER_BYTES) return undefined;
  try {
    const v = JSON.parse(raw) as Partial<Letter>;
    if (typeof v.text !== "string" || typeof v.fromId !== "string") return undefined;
    return {
      fromId: v.fromId,
      fromName: typeof v.fromName === "string" ? v.fromName : v.fromId,
      fromCwd: typeof v.fromCwd === "string" ? v.fromCwd : "",
      fromRole: typeof v.fromRole === "string" ? v.fromRole : undefined,
      // Strip ANSI escape sequences and remaining C0/C1 control chars (keeping
      // \n and \t): letter text is rendered into the receiver's TUI, so raw
      // escape/control bytes would inject terminal output beyond the
      // model-facing preamble.
      text: v.text
        .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
        .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u000d]/g, ""),
      sentAt: typeof v.sentAt === "number" ? v.sentAt : 0,
    };
  } catch {
    return undefined;
  }
}

export interface Mailbox {
  deposit(letter: Omit<Letter, "sentAt"> & { sentAt?: number }): string;
  /** Atomically claim before reading: concurrent watchers cannot deliver one letter twice. */
  drain(): ReceivedLetter[];
  mailCount(): number;
  isEmpty(): boolean;
  acknowledge(letter: ReceivedLetter): void;
  requeue(letter: ReceivedLetter): void;
  watch(onLetters: (letters: ReceivedLetter[]) => void): { poll(): void; close(): void };
}

export function writeReceipt(path: string, status: ReceiptStatus): void {
  const temp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(temp, `${JSON.stringify({ status })}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(temp, path);
  const cleanup = setTimeout(() => discardFile(path), 30_000);
  cleanup.unref?.();
}

/** Read and consume the policy receipt; undefined means pending or malformed. */
export function readReceipt(path: string): ReceiptStatus | undefined {
  let size: number;
  try {
    if (!lstatSync(path).isFile()) return undefined;
    size = lstatSync(path).size;
  } catch {
    return undefined;
  }
  // Oversized receipts are malformed and dropped; a transient read error
  // leaves the receipt in place so a delivered message is not misreported.
  if (size > MAX_RECEIPT_BYTES) {
    discardFile(path);
    return undefined;
  }
  const raw = readBounded(path, MAX_RECEIPT_BYTES);
  if (raw === undefined) return undefined;
  let status: ReceiptStatus | undefined;
  try {
    const parsed = JSON.parse(raw) as { status?: unknown };
    if (parsed.status === "delivered" || parsed.status === "rejected" || parsed.status === "error") status = parsed.status;
  } catch {
    discardFile(path);
    return undefined;
  }
  if (!status) {
    discardFile(path);
    return undefined;
  }
  discardFile(path);
  return status;
}

export function createMailbox(dir: string, opts: { create?: boolean } = {}): Mailbox {
  if (opts.create) mkdirSync(dir, { recursive: true, mode: 0o700 });

  const deposit = (letter: Omit<Letter, "sentAt"> & { sentAt?: number }): string => {
    const full: Letter = { ...letter, sentAt: letter.sentAt ?? Date.now() };
    const body = `${JSON.stringify(full)}\n`;
    const envelopeBytes = Buffer.byteLength(body, "utf8") - Buffer.byteLength(full.text, "utf8");
    if (Buffer.byteLength(full.text, "utf8") > MAX_LETTER_BYTES - envelopeBytes) {
      throw new LetterTooLargeError(Buffer.byteLength(full.text, "utf8"), MAX_LETTER_BYTES - envelopeBytes);
    }
    if (!existsSync(dir)) {
      // Never invent an inbox: a missing target is an unknown peer, not a new one.
      throw new Error(`No mailbox at ${dir}`);
    }
    const target = join(dir, letterName(full.sentAt));
    const temp = `${target}.tmp`;
    writeFileSync(temp, body, { encoding: "utf8", mode: 0o600 });
    renameSync(temp, target);
    return target;
  };

  const acknowledge = (letter: ReceivedLetter): void => {
    discardFile(letter.claimPath);
  };

  const requeue = (letter: ReceivedLetter): void => {
    const original = letter.receiptPath.slice(0, -RECEIPT_SUFFIX.length);
    try {
      if (!lstatSync(letter.claimPath).isFile()) return;
      // Never discard the claim just because the original name is occupied:
      // a planted collision would otherwise destroy the in-flight letter.
      const target = existsSync(original) ? join(dir, letterName(letter.sentAt)) : original;
      renameSync(letter.claimPath, target);
    } catch {
      // Leave the claim for crash recovery if it cannot be moved now.
    }
  };

  const drain = (): ReceivedLetter[] => {
    let names: string[];
    try {
      names = readdirSync(dir);
      recoverClaims(dir, names);
      names = readdirSync(dir);
    } catch {
      return [];
    }
    const letters: ReceivedLetter[] = [];
    for (const name of names.filter((n) => n.endsWith(".json")).sort()) {
      const path = join(dir, name);
      try {
        if (!lstatSync(path).isFile()) continue;
      } catch {
        continue;
      }
      const claimPath = `${path}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.claim`;
      try {
        // Rename is the mailbox claim: only one owner can move a letter out of
        // its visible name, so concurrent watchers cannot deliver it twice.
        renameSync(path, claimPath);
      } catch {
        continue;
      }
      const raw = readBounded(claimPath, MAX_LETTER_BYTES);
      if (raw === undefined) {
        discardFile(claimPath);
        continue;
      }
      const letter = parseLetter(raw);
      if (letter) {
        const received = { ...letter } as ReceivedLetter;
        Object.defineProperties(received, {
          receiptPath: { value: `${path}${RECEIPT_SUFFIX}`, enumerable: false },
          claimPath: { value: claimPath, enumerable: false },
        });
        letters.push(received);
      } else {
        discardFile(claimPath);
      }
    }
    return letters;
  };

  const mailCount = (): number => {
    try {
      return readdirSync(dir).filter((n) => n.endsWith(".json")).length;
    } catch {
      return 0;
    }
  };

  const watch = (onLetters: (letters: ReceivedLetter[]) => void) => {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const debounceMs = 25;
    let pending: ReturnType<typeof setTimeout> | undefined;
    let closed = false;

    const run = () => {
      pending = undefined;
      if (closed) return;
      const letters = drain();
      if (letters.length > 0) onLetters(letters);
    };
    const schedule = () => {
      if (closed || pending) return;
      pending = setTimeout(run, debounceMs);
      pending.unref?.();
    };

    let watcher: FSWatcher | undefined;
    try {
      watcher = watchDir(dir, schedule);
      watcher.on("error", () => {});
    } catch {
      watcher = undefined;
    }
    // A watcher error is not fatal — the poll below still finds the mail.
    const timer = setInterval(schedule, DRAIN_POLL_MS);
    timer.unref?.(); // never let the mailbox keep the process alive
    schedule();

    return {
      poll: schedule,
      close() {
        closed = true;
        if (pending) clearTimeout(pending);
        clearInterval(timer);
        watcher?.close();
      },
    };
  };

  return { deposit, drain, mailCount, isEmpty: () => mailCount() === 0, watch, acknowledge, requeue };
}