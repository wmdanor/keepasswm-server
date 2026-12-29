## Summary
- Describe the problem solved, the security/reliability invariants affected, and why the change is needed.

## Verification Checklist
- [ ] Nothing hand-written duplicates the Rust stdlib or proven dependencies (`keepasswm-core-sync-protocol`, `sha2`, `rustix`, `subtle`, `clap`); any new dependency is justified above.
- [ ] `Cargo.lock` is committed and up to date with `Cargo.toml` (no local relative `path = "../"` dependencies).
- [ ] `cargo fmt --all -- --check` passes cleanly.
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes cleanly.
- [ ] `KEEPASSWM_REQUIRE_SSHD_TEST=1 cargo test --workspace --locked` passes (including concurrency CAS, sub-second `inotify` push, backup rotation, and real OpenSSH `ForceCommand` tests).
- [ ] `cargo deny --locked check` passes cleanly.
- [ ] `cargo mutants --cargo-arg=--locked --no-shuffle` passes cleanly.
- [ ] Static Linux musl builds (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) pass and verify zero dynamic `INTERP`/`NEEDED` entries.
- [ ] `./scripts/dev/security-hygiene.sh` and `python3 scripts/dev/check-pr-security-audit.py --self-test` pass cleanly.

---

## Transparent Security Audit Requirement
Every Pull Request targeting `main` must pass the `security-audit/transparent-review` gate (`.github/workflows/security-audit-gate.yml` / `scripts/dev/check-pr-security-audit.py`) following [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md):
- **Light PRs** (docs or allowlisted test-only changes, excluding workflow/agent governance and build/config files): require one independent non-author `Audit-Role: peer` `## Security Audit` (`Audit-Status: PASS` on current `HEAD`) paired with an authorized `<!-- agent-handoff:v1 ... -->` comment declaring `author: <provider>`.
- **Full-risk PRs** (any `src/**`, `Cargo.toml`, `Cargo.lock`, `.cargo/**`, `deny.toml`, `.github/**`, `scripts/**`, or governance files): require both a blind non-author `Audit-Role: peer` audit and a pre-committed, post-peer-revealed `Audit-Role: author` audit (`Audit-Status: PASS` on exact `HEAD`) from two distinct allowlisted providers (`antigravity`, `claude`, `codex`, `human`).

```markdown
<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `<40-char-head-sha>`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Audited diff, modified modules, untrusted inputs, and trust boundaries.

### Secrets, Memory & Clipboard
- Zero-knowledge guarantees, secret/path non-reflection in errors, file permissions (`0600`/`0700`), and temp file cleanup.

### Input Validation & UI Safety
- Wire framing bounds (`MAX_HEADER_BYTES`), stream desync safety, `VaultName` / KDBX magic checks, dirfd containment, and symlink/FIFO refusal.

### Regression Verification
- Verification commands run and pass counts (unit, concurrency, push latency, `sshd` `ForceCommand`, `cargo-deny`, `cargo-mutants`, musl static builds).

### Findings
- `None` (only High and Medium findings block; Low findings get a fix or short reply).
```
