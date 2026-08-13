/**
 * What a session does with mail that arrives.
 *
 * Defaults are permissive on purpose: peer text is the session's own network
 * of developer sessions, so the default is ACCEPT with no confirm dialogs.
 * `refuse` remains as the explicit opt-out.
 *
 * Loops between two agents are broken structurally: identical repeats are
 * dropped, a fast sender is throttled, and a backlog the agent is not
 * consuming stops growing.
 */
export type InboundMode = "accept" | "refuse";
export type Verdict = "deliver" | "refuse" | "drop";

export interface Decision {
  verdict: Verdict;
  reason?: string;
}

export interface PolicyLimits {
  dedupeWindowMs: number;
  rateWindowMs: number;
  ratePerWindow: number;
  maxPending: number;
}

export const DEFAULT_LIMITS: PolicyLimits = {
  dedupeWindowMs: 10_000,
  rateWindowMs: 30_000,
  ratePerWindow: 8,
  maxPending: 50,
};

/** Default is accept; an invalid explicit mode fails closed as refuse. */
export function parseInboundMode(value: string | undefined): InboundMode {
  if (value === undefined || value === "") return "accept";
  if (value === "accept" || value === "refuse") return value;
  return "refuse";
}

export function createPolicy(
  opts: { mode?: InboundMode; limits?: Partial<PolicyLimits> } = {},
) {
  const mode = opts.mode ?? "accept";
  const limits = { ...DEFAULT_LIMITS, ...(opts.limits ?? {}) };

  const lastText = new Map<string, { text: string; at: number }>();
  const arrivals = new Map<string, number[]>();

  const record = (fromId: string, now: number): number => {
    const cutoff = now - limits.rateWindowMs;
    const times = (arrivals.get(fromId) ?? []).filter((at) => at > cutoff);
    times.push(now);
    arrivals.set(fromId, times);
    return times.length;
  };

  const admit = (
    fromId: string,
    text: string,
    pending: number,
    now: number,
  ): Decision => {
    if (mode === "refuse") return { verdict: "refuse", reason: "This session refuses peer messages." };

    const previous = lastText.get(fromId);
    if (previous && previous.text === text && now - previous.at < limits.dedupeWindowMs) {
      record(fromId, now);
      return { verdict: "drop", reason: "Identical to the previous message from this sender." };
    }

    const count = record(fromId, now);
    if (count > limits.ratePerWindow) {
      return {
        verdict: "drop",
        reason: `More than ${limits.ratePerWindow} messages from this sender in ${Math.round(limits.rateWindowMs / 1000)}s.`,
      };
    }
    if (pending >= limits.maxPending) {
      return { verdict: "drop", reason: `${limits.maxPending} messages are already waiting to be read.` };
    }

    lastText.set(fromId, { text, at: now });
    return { verdict: "deliver" };
  };

  /**
   * Undo the dedupe mark for a sender whose letter is being requeued: a retry
   * of the SAME letter must not be dedupe-dropped and then misreported as
   * rejected. Rate/backlog arrivals are intentionally kept.
   */
  const rollback = (fromId: string): void => {
    lastText.delete(fromId);
  };

  return { admit, rollback };
}

export type Policy = ReturnType<typeof createPolicy>;