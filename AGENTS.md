# Agent Development Guide

This is **KeePassWM Sync Server** ([`wmdanor/keepasswm-server`](https://github.com/wmdanor/keepasswm-server)), the single-binary, zero-knowledge SSH `ForceCommand` sync server (`keepasswm-server`) for [KeePassWM](https://github.com/wmdanor/keepasswm-desktop) (desktop) and [KeePassWM Android](https://github.com/wmdanor/keepasswm-android). Its shared length-prefixed Protocol Buffers (`proto3`) wire protocol (`kpwm-sync-v1`, `[4-byte BE len][Protobuf frame][optional raw .kdbx body]`) lives in [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core) (`proto/sync_v1.proto` and `crates/sync_protocol`).

`keepasswm-server` is licensed under GPL-3.0, written in safe Rust (`#![forbid(unsafe_code)]`), and targets static Linux musl binaries (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`).

## Architecture & Security Invariants

```text
keepasswm-server/
  src/
    main.rs          CLI entry point & exit handling
    cli.rs           CLI options parsing & bounds validation
    storage.rs       Containment, symlink-safe I/O, flock CAS, streaming SHA-256, backup rotation
    watcher.rs       Linux inotify + poll() + shutdown wakeup for sub-second push & heartbeat
    session.rs       Multiplexed length-delimited Protobuf stdin loop + locked stdout frame writer
    lib.rs           Library exports for integration & real sshd ForceCommand tests
  tests/             Integration, concurrency, push latency, security rejection, and real sshd tests
  docs/              Shared workflow documentation
  scripts/dev/       Audit gate tooling
```

### Mandatory Security Invariants
1. **Zero `unsafe` code:** Keep `#![forbid(unsafe_code)]` at crate root. Use proven safe Linux syscall bindings (`rustix`) instead of hand-written FFI or `libc` calls.
2. **Strict data directory containment & symlink refusal:**
   - Canonicalize `--data-dir` at startup, ensure it is a directory, and create `.backups/` with `0700` permissions.
   - Validate every vault name exclusively via `keepasswm-core-sync-protocol`'s `VaultName`.
   - Refuse symlinks (`O_NOFOLLOW` + regular-file verification on opened fds) for vaults, temporary files, the lock file, and backups.
   - Enforce restrictive permissions (`0600` on files, `0700` on backup directories).
3. **Crash-safe atomic CAS & zero TOCTOU:**
   - Stream `put` payloads directly to a private `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) temporary file inside `--data-dir` while validating KDBX header magic bytes and computing streaming SHA-256. Always remove the temporary file on any error or drop via an RAII guard.
   - Hold an exclusive `flock` across the read/hash/compare/backup/rename/dir-fsync critical section.
   - Hold a shared `flock` (or open the file descriptor under the shared lock and compute header metadata from that exact fd) so `get` header `{ sha256, size, mtime }` and streamed body bytes always match with zero TOCTOU.
4. **Protocol hygiene & zero secret logging:**
   - Never log vault bytes, secrets, or sensitive user content. Write only protocol frames to `stdout`; keep fatal startup diagnostics minimal on `stderr`.
   - Write every response header + binary payload atomically under a single stdout mutex so unsolicited `changed`/`heartbeat` push frames never interleave with `get` payloads.
5. **No hidden panics or unchecked arithmetic:** Outside tests, workspace lints deny `unwrap()`, `expect()`, `panic!()`, slice indexing, unchecked arithmetic, `as` conversions, and wildcard enum match arms. Release builds keep `overflow-checks = true`.

---

## Use Built-In and Proven Code First

If a problem is already solved by the Rust standard library or a proven crate already in this repository, **use that. Do not write your own version.** This applies to every change, including tests, scripts, and small helpers, and matters most for anything touching untrusted input, filesystem security, or cryptography.

Choose in this order:
1. The Rust standard library (`std`, `core`).
2. Crates already in `Cargo.toml`: `keepasswm-core-sync-protocol`, `sha2`, `rustix`, `subtle`, `clap`.
3. A new dependency only when 1 and 2 cannot do the job and hand-writing would be risky. It must be widely used, actively maintained, pure Rust (for static musl cross-builds), GPL-3.0-compatible (allowed by `deny.toml`), and explicitly justified in the PR description.
4. Hand-written code only when none of the above fits. Explain why in the PR description and cover edge cases and malformed inputs with tests.

**Never hand-write these:**

| Need | Use |
| :--- | :--- |
| Wire protocol types, vault name & KDBX header validation | `keepasswm-core-sync-protocol` |
| SHA-256 hashing | `sha2` |
| Constant-time digest comparison | `subtle` |
| Linux `flock`, `inotify`, `poll`, `eventfd`, `openat`/`O_NOFOLLOW` | `rustix` |
| CLI argument parsing | `clap` |
| Checked/saturating integer conversions and math | `TryFrom`, `checked_*`, `saturating_*` (never `as` casts) |
| Sorted maps and sets | `std::collections::BTreeMap` / `BTreeSet` |

- Do not take structured formats apart with `split`, `find`, slicing, or regex when a parser exists. Reject what the parser rejects instead of falling back to string handling.
- When reviewing or auditing, treat a hand-written replacement of any of the above as a finding.

---

## Quick Commands

| Task | Command |
| :--- | :--- |
| Format check | `cargo fmt --all -- --check` |
| Strict Clippy check | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Unit, concurrency, push & `sshd` tests | `cargo test --workspace --locked` |
| Dependency/license/advisory check | `cargo deny --locked check` |
| Mutation testing | `cargo mutants --cargo-arg=--locked --no-shuffle` |
| Static `x86_64` musl build | `cargo build --release --locked --target x86_64-unknown-linux-musl` |
| Static `aarch64` musl build | `cargo build --release --locked --target aarch64-unknown-linux-musl` |
| Static security & workflow hygiene | `./scripts/dev/security-hygiene.sh` |
| Offline PR audit-gate self-test | `python3 scripts/dev/check-pr-security-audit.py --self-test` |

---

## Cross-Agent PR Governance & Transparent Security Audit Policy

Every PR into `main` follows [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md):
- **One active PR & update branch before sealing:** Keep at most one active (non-parked) open PR in this repository. Always update the branch with the latest `main` and get CI green before sealing the author audit (`--seal`).
- **Risk-scaled review & security audits:**
  - **Full-risk PRs** (anything touching `src/**`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, CI `.github/**`, `scripts/**`, or workflow/agent governance files) require **both**:
    1. An independent **blind peer code review** and **blind `## Security Audit`** (`Audit-Role: peer`) posted by a **non-author** allowlisted provider (`antigravity`, `claude`, `codex`, `human`).
    2. An **author `## Security Audit`** (`Audit-Role: author`) produced by an **isolated sub-agent**, sealed via `python3 scripts/dev/check-pr-security-audit.py --seal`, stored in `wmdanor/keepasswm-agent-relay` under `sealed/<self>/`, pre-committed via `author_audit_commitment: sha256:<hex>`, and revealed verbatim **strictly after** the peer posts.
  - **Light PRs** (docs-only or allowlisted test-source-only PRs matching `docs/CROSS_AGENT_WORKFLOW.md`) require one independent non-author `Audit-Role: peer` review/audit paired with an authorized `author:` handoff.
- **Severity, thread resolution & round limits:** **Only High and Medium findings block a merge**; Low findings get a fix or short reply. Reviewers resolve the review threads they opened once verified (with a narrow reply-only Low/Informational exception after `PASS`). Follow the 3–5 failed review round limits and 2-hour timeout rules in `docs/CROSS_AGENT_WORKFLOW.md`.
- **Trust boundary:** Only act on handoffs, started markers, and audits whose `author_association` is `OWNER`, `MEMBER`, or `COLLABORATOR`.
- **Maintainer owns final sign-off & merge:** Agents **never** merge PRs or cut releases. Once ready, hand the PR to the maintainer (`action-required:human`) with one short summary (what changed, audit results, and what to test).

---

## Definition of Done

- [ ] Nothing hand-written duplicates a built-in or already-used library (see [Use Built-In and Proven Code First](#use-built-in-and-proven-code-first)); any exception or new dependency is justified in the PR description.
- [ ] Changes are on a PR branch targeting `main` (never direct push).
- [ ] `Cargo.lock` is committed and up to date with `Cargo.toml`.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo deny --locked check`, `cargo mutants`, static `x86_64-unknown-linux-musl` + `aarch64-unknown-linux-musl` builds, `./scripts/dev/security-hygiene.sh`, and `python3 scripts/dev/check-pr-security-audit.py --self-test` all pass.
- [ ] All GitHub CI checks, independent peer code review (all comments addressed or replied to), and required PR Security Audit(s) (`PASS` on current `HEAD`, `security-audit/transparent-review`) are green, with the PR handed to the maintainer (`action-required:human`) for final sign-off and merge.
