# Changelog

## 0.1.0

Initial public release. Session-to-session plain-text mailboxes for Pi:

- One model tool `peer` (`action=list` discovery, `action=send` messaging); human `/peers` command lists every record.
- Prompt-free `accept` inbound by default (including pi-task subagents); `refuse` as the only opt-out; invalid inbound values fail closed.
- Roles `user` / `companion` / `task` (pi-task children self-label); no-authority preamble on every delivery; 32 KB plain-text cap with ANSI/control stripping.
- Hardened: cwd+session hash identity, owner-token lease fencing, atomic claims/requeue with fresh-name collision handling, dead-process claim and record-lock recovery, transient-vs-replacement heartbeat distinction, dead-pid presence decay with safe sweep, bounded reads, receipts (delivered/rejected/error) with honest queued wording.
- Agent creation and lifecycle intentionally stay with `pi-task`; this package is transport only.
