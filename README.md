# KeePassWM Sync Server (`keepasswm-server`)

Zero-knowledge, single-binary SSH `ForceCommand` sync server for [KeePassWM](https://github.com/wmdanor/keepasswm-desktop) (desktop) and [KeePassWM Android](https://github.com/wmdanor/keepasswm-android).

## Why `keepasswm-server`?

- **Zero-knowledge storage:** Only encrypted `.kdbx` blobs are stored. The server checks KDBX header magic bytes and SHA-256 hashes, and never sees master passwords, key files, or decrypted entries.
- **No daemon, no open WAN ports, no TLS certificates:** OpenSSH launches `keepasswm-server` on demand via `ForceCommand` over your home LAN or WireGuard VPN using SSH public-key authentication.
- **Atomic compare-and-swap (`put`):** Uploads stream directly to a `0600` temporary file (refusing symlinks), acquire an exclusive `flock`, verify `expected_sha256` against the current vault, `fsync`, and atomically `rename`. Concurrent writers never overwrite each other — a conflict returns the current vault metadata so the client merges locally and retries.
- **Sub-second cross-device push:** Linux `inotify` watches the data directory and delivers `changed` events over open SSH sessions as soon as another device saves a vault, with periodic `heartbeat` frames to keep connections healthy.
- **Immutable encrypted backups:** Every successful overwrite archives the previous encrypted `.kdbx` under `.backups/<vault>.d/` as `YYYY-MM-DD_HH-MM-SS.mmmZ_<8hex>.kdbx` (retaining the newest 50 copies by default). Backup paths are never reachable through the sync protocol.

## Quick Setup (Home Linux Server over LAN or WireGuard)

1. **Install the static binary** (`x86_64` or `aarch64` from [GitHub Releases](https://github.com/wmdanor/keepasswm-server/releases), using the updater below, or built with `cargo build --release --locked`):

   ```bash
   sudo install -m 0755 keepasswm-server /usr/local/bin/keepasswm-server
   ```

2. **Create a dedicated unprivileged user and private vault directory:**

   ```bash
   sudo useradd --system --create-home --shell /bin/sh keepasswm-server
   sudo usermod -p '*' keepasswm-server
   sudo install -d -m 0700 -o keepasswm-server -g keepasswm-server /var/lib/keepasswm-server
   sudo install -d -m 0700 -o keepasswm-server -g keepasswm-server /home/keepasswm-server/.ssh
   ```

   - `--shell /bin/sh` is required because OpenSSH invokes `ForceCommand` via `$SHELL -c "..."` (using `/usr/sbin/nologin` breaks sync sessions). Interactive shell access remains impossible once `ForceCommand`, `PermitTTY no`, and `AllowTcpForwarding no` are configured below.
   - `sudo usermod -p '*' keepasswm-server` replaces the `!` locked-account marker that `useradd --system` writes into `/etc/shadow`. With OpenSSH's default `UsePAM yes` (such as on Debian/Ubuntu), a `!` entry rejects SSH public-key logins too; `*` keeps password logins impossible while allowing SSH public-key authentication.

3. **Authorize each device's SSH public key** in `/home/keepasswm-server/.ssh/authorized_keys`:

   ```text
   restrict ssh-ed25519 AAAA... desktop-device
   restrict ssh-ed25519 AAAA... android-device
   ```

   Set strict ownership and permissions so `sshd` accepts the file:

   ```bash
   sudo chown keepasswm-server:keepasswm-server /home/keepasswm-server/.ssh/authorized_keys
   sudo chmod 600 /home/keepasswm-server/.ssh/authorized_keys
   ```

   Use dedicated vault-sync SSH keys for `keepasswm-server`, kept separate from the SSH admin key you use to manage the server and run `sudo keepasswm-server-update`. *(Optionally bind the command per key with `restrict,command="/usr/local/bin/keepasswm-server --data-dir /var/lib/keepasswm-server"` if you do not use a `Match User` `ForceCommand` block.)*

4. **Restrict the account in `/etc/ssh/sshd_config.d/keepasswm-server.conf`** (note that `sshd` overrides `authorized_keys` `command=` when `ForceCommand` is set):

   ```sshdconfig
   Match User keepasswm-server
       ForceCommand /usr/local/bin/keepasswm-server --data-dir /var/lib/keepasswm-server
       PasswordAuthentication no
       KbdInteractiveAuthentication no
       PubkeyAuthentication yes
       AllowTcpForwarding no
       AllowStreamLocalForwarding no
       AllowAgentForwarding no
       PermitTunnel no
       X11Forwarding no
       PermitTTY no
   ```

   If your `/etc/ssh/sshd_config` restricts logins with `AllowUsers` (or `AllowGroups`), add `keepasswm-server` to that directive as well. Reload OpenSSH (`sudo sshd -t && sudo systemctl reload sshd`) and keep SSH reachable only on your LAN or WireGuard interface.

## Updating over SSH (Headless Servers)

`keepasswm-server` publishes clean SemVer stable releases (`v0.1.0`, `v0.1.1`, `v0.2.0`, ...) marked `Latest` whenever `Cargo.toml`'s `version` is bumped and merged to `main` (or when a `v*` tag is pushed). Normal merges to `main` that do not bump `Cargo.toml` automatically update the rolling `nightly` GitHub prerelease without changing `Latest`. Release and CI binaries embed their short commit SHA in `keepasswm-server --version` (for example, `keepasswm-server 0.1.0 (5db1385)`).

`scripts/keepasswm-server-update.sh` provides a non-interactive POSIX shell updater that downloads official static musl tarballs over HTTPS (TLS 1.2+), verifies `SHA256SUMS` strictly against the expected filename, checks `--version` before swapping, saves the previous binary to `/usr/local/bin/keepasswm-server.prev`, and performs an atomic same-filesystem replace.

### One-Time Updater Install

```bash
(
  set -eu
  tmp_updater="$(mktemp)"
  trap 'rm -f "$tmp_updater"' EXIT
  curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    https://raw.githubusercontent.com/wmdanor/keepasswm-server/main/scripts/keepasswm-server-update.sh \
    -o "$tmp_updater" && \
    test -s "$tmp_updater" && \
    sudo install -m 0755 -o root -g root "$tmp_updater" /usr/local/bin/keepasswm-server-update
)
```

### Non-Interactive SSH Update Commands

```bash
# Update to the latest stable release
ssh homeserver 'sudo keepasswm-server-update'

# Update to latest stable and signal active sessions to reconnect (~1s)
ssh homeserver 'sudo keepasswm-server-update --reconnect'

# Dry-run check without changing anything on disk
ssh homeserver 'sudo keepasswm-server-update --check'

# Install or update to the rolling nightly prerelease from main
ssh homeserver 'sudo keepasswm-server-update --nightly --reconnect'

# Pin an exact stable release tag (e.g. v0.1.0 or v0.1.1)
ssh homeserver 'sudo keepasswm-server-update v0.1.0'

# Install a PR preview prerelease build (e.g. PR #5) for pre-merge testing
ssh homeserver 'sudo keepasswm-server-update --pr 5 --reconnect'

# Instant atomic rollback to /usr/local/bin/keepasswm-server.prev
ssh homeserver 'sudo keepasswm-server-update --rollback --reconnect'
```

### Optional Passwordless `sudoers` Rule

For non-interactive SSH updates without a `sudo` password prompt, create `/etc/sudoers.d/keepasswm-server-update` (mode `0440`, validated with `sudo visudo -c -f /etc/sudoers.d/keepasswm-server-update`), replacing `<your-admin-user>` with your SSH admin account:

```sudoers
<your-admin-user> ALL=(root) NOPASSWD: \
    /usr/local/bin/keepasswm-server-update "", \
    /usr/local/bin/keepasswm-server-update --reconnect, \
    /usr/local/bin/keepasswm-server-update --check, \
    /usr/local/bin/keepasswm-server-update --nightly, \
    /usr/local/bin/keepasswm-server-update --nightly --reconnect, \
    /usr/local/bin/keepasswm-server-update --rollback, \
    /usr/local/bin/keepasswm-server-update --rollback --reconnect
```

Omit the `--nightly` lines above if you only want passwordless stable releases. If you also want passwordless `--pr <N>` or pinned-tag updates over SSH, allow both bare and parameterized invocations (`/usr/local/bin/keepasswm-server-update "", /usr/local/bin/keepasswm-server-update *`) — as defense in depth, `keepasswm-server-update` automatically passes `curl -q`, clears caller TLS/curl config env vars, and refuses `--base-url`, `--install-path`, and `--allow-insecure-test-http` whenever invoked via `sudo`/`doas`/`pkexec`. Ensure `/usr/local/bin/keepasswm-server-update` is owned by `root:root` with mode `0755` so only root can modify it.

## CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--data-dir <PATH>` | *(required)* | Existing directory containing `.kdbx` vaults and `.backups/` |
| `--keep-backups <N>` | `50` | Number of previous encrypted vault versions to keep per vault (`0` disables backups) |
| `--max-vault-bytes <N>` | `67108864` (64 MiB) | Maximum accepted `.kdbx` upload size in bytes |
| `--heartbeat-secs <N>` | `30` | Interval in seconds between `heartbeat` events on subscribed sessions |
| `--version` | — | Print version and exit |
| `--help` | — | Print usage and exit |

## Protocol

`keepasswm-server` speaks the length-prefixed Protocol Buffers (`proto3`) `kpwm-sync-v1` protocol (`[4-byte big-endian u32 header length][Protobuf frame][optional exact raw .kdbx body]`) defined in [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core) (`proto/sync_v1.proto` and `crates/sync_protocol`).

## Companion Repositories

- Core library & sync protocol: [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core)
- Desktop app: [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop)
- Android app: [`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android)
- Browser extension: [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension)

## License

Licensed under the GNU General Public License v3.0 — see [LICENSE](LICENSE).
