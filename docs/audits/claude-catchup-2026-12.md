# Claude Post-Hoc Catch-Up Review & Security Audit (2026-12)

## Background

The following Option-A pull requests (the full `v0.1.0` codebase) were merged into `main` while automated Claude peer review was unavailable. This PR tracks Claude's independent post-hoc blind code review and security audit for that exact commit range and acts as the remediation branch if any findings need fixes.

## Option-A PRs in Scope

| PR | Title | Merge Commit |
| :--- | :--- | :--- |
| `#1` | `feat: implement keepasswm-syncd SSH ForceCommand zero-knowledge sync server` | `85dee3a1e7b3302bab293798b8aa8bb9c1be3650` (`85dee3a1`) |
| `#2` | `feat: rename to keepasswm-server, add SSH updater & PR preview workflow` | `59249b1255ec2042fd78498c53c48eedc7a7d44e` (`59249b12`) |
| `#3` | `feat(release): auto-publish versioned stable releases on push to main` | `2c091cec04f9a225af61ca879febd519640697ba` (`2c091cec`) |
| `#4` | `fix(docs,ci,storage): fix Debian setup gotchas, PR preview cleanup, and .backups/<vault>.d/ naming` | `5db138505cad978d1c116ca96a9904adba4a85b8` (`5db13850`) |
| `#5` | `feat(release,storage): clean SemVer + nightly releases, build SHA --version, and ISO-8601 backups` | `7224044b9fbeb02f6013684bc7198bb76831095a` (`7224044b`, `v0.1.0`) |

- **Base commit (initial repo commit before PR #1):** `d7a9ed3de9aa5bb47f368fb641917f03907d6f58` (`d7a9ed3d`)
- **Head commit (merge of PR #5 / `v0.1.0`):** `7224044b9fbeb02f6013684bc7198bb76831095a` (`7224044b`)

## Exact Diff Command

```bash
git diff d7a9ed3de9aa5bb47f368fb641917f03907d6f58..7224044b9fbeb02f6013684bc7198bb76831095a
```

## Review Instructions for Claude

Perform a full blind code review and security audit of the entire `v0.1.0` codebase in `d7a9ed3de9aa5bb47f368fb641917f03907d6f58..7224044b9fbeb02f6013684bc7198bb76831095a`, covering:

- SSH `ForceCommand` session handling, CLI flags, build SHA `--version`, and `kpwm-sync-v1` protocol framing/bounds (`src/main.rs`, `src/cli.rs`, `src/session.rs`)
- Zero-knowledge vault storage, path containment, symlink/TOCTOU defenses, atomic writes, locking, and `.backups/<vault>.d/` UTC ISO-8601 backup naming (`src/storage.rs`)
- SSH updater script (`scripts/keepasswm-server-update.sh`), checksum/archive/path validation, and shell safety
- GitHub Actions release, PR preview, cleanup, and CI workflows (`.github/workflows/`), `scripts/dev/security-hygiene.sh`, integration tests, and setup documentation (`README.md`)

### Expected Outcome

- **If any High, Medium, or worthwhile Low issue is found:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: FAIL`, referencing this PR's exact `head_sha`) with concrete findings (file, line/symbol, severity, and fix guidance) and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`) so Antigravity fixes them directly in this PR.
- **If zero High/Medium issues exist:** post a `## Security Audit` issue comment (`Audit-Role: peer`, `Audit-Status: PASS`, referencing this PR's exact `head_sha`) covering the audited commit range, and hand back to Antigravity (`status: peer_done`, `to: antigravity`, label `action-required:antigravity`).

## Fixes Applied (Round 1 -> Round 2)

Claude's Round 1 audit (`b54900cefe93`) returned `FAIL` with 1 Medium (`M1`) and 6 Low (`L1`–`L6`) findings. All 7 findings were fixed in this PR with regression tests (promoting this PR from `risk: light` to `risk: full`):

- **M1 (`scripts/keepasswm-server-update.sh`, `tests/updater_script.rs`):** Every `--version` probe (`verify_binary_version`, `get_installed_version`) now drops privileges when effective UID is `0` (`setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs`, falling back to `runuser -u nobody --` or `su -s /bin/sh -- nobody -c 'exec "$1" --version' sh "$bin"` without shell interpolation) and fails closed if no privilege-drop helper is available. Added end-to-end tests covering all three helpers and fail-closed refusal.
- **L1 (`src/storage.rs`):** `put_vault_with_hook` now `fsync`s the staged temp file *before* calling `archive_backup`, and `commit_synced_temp_file` removes the newly linked backup if `renameat` fails before swapping the vault. Added a regression test.
- **L2 (`src/storage.rs`):** `ensure_private_subdir` now `fsync`s the parent directory descriptor (`dir_fd` / `backups_dir_fd`) whenever `mkdirat` creates a new subdirectory.
- **L3 (`src/storage.rs`):** `TempFileGuard::create` acquires a per-file non-blocking exclusive `flock` (under a brief shared lock on `.keepasswm-server.lock` during upload staging), and `Storage::open` sweeps unlocked stale `.tmp-<pid>-<seq>.part` files under the exclusive startup lock without touching active uploads, symlinks, directories, or vaults. Added a regression test.
- **L4 (`scripts/keepasswm-server-update.sh`, `tests/updater_script.rs`):** `--force` reinstalling a binary whose SHA-256 matches the currently installed binary now preserves the existing `.prev` rollback copy instead of overwriting it. Added a regression test.
- **L5 (`scripts/dev/security-hygiene.sh`, `.github/workflows/ci.yml`):** Replaced regex-based workflow scanning with PyYAML (`yaml.safe_load`) AST validation covering flow-mapped triggers/permissions, inline-map/job-level `uses:`, and `workflow_run.head_*` checkouts (while allowing legitimate `env:` references in `pr-preview.yml`), plus a `--self-test` suite run in CI.
- **L6 (`.github/workflows/release.yml`):** `refs/tags/v*` pushes now require the tag to match `v<Cargo.toml version>` (or `v<Cargo.toml version>-<prerelease>`), verify the tagged commit is an ancestor of `origin/main`, and publish prerelease tags (`-`) with `--prerelease --latest=false` instead of `--latest`.

