# KeePassWM Sync Server (`keepasswm-syncd`)

Zero-knowledge, single-binary SSH `ForceCommand` sync server for [KeePassWM](https://github.com/wmdanor/keepasswm-desktop) (desktop) and [KeePassWM Android](https://github.com/wmdanor/keepasswm-android).

## Why `keepasswm-syncd`?

- **Zero-knowledge storage:** Only encrypted `.kdbx` blobs are stored. The server checks KDBX header magic bytes and SHA-256 hashes, and never sees master passwords, key files, or decrypted entries.
- **No daemon, no open WAN ports, no TLS certificates:** OpenSSH launches `keepasswm-syncd` on demand via `ForceCommand` over your home LAN or WireGuard VPN using SSH public-key authentication.
- **Atomic compare-and-swap (`put`):** Uploads stream directly to a `0600` temporary file (refusing symlinks), acquire an exclusive `flock`, verify `expected_sha256` against the current vault, `fsync`, and atomically `rename`. Concurrent writers never overwrite each other — a conflict returns the current vault metadata so the client merges locally and retries.
- **Sub-second cross-device push:** Linux `inotify` watches the data directory and delivers `changed` events over open SSH sessions as soon as another device saves a vault, with periodic `heartbeat` frames to keep connections healthy.
- **Immutable encrypted backups:** Every successful overwrite archives the previous encrypted `.kdbx` under `.backups/<vault>/` (retaining the newest 50 copies by default). Backup paths are never reachable through the sync protocol.

## Quick Setup (Home Linux Server over LAN or WireGuard)

1. **Install the static binary** (`x86_64` or `aarch64` from [GitHub Releases](https://github.com/wmdanor/keepasswm-server/releases), or build with `cargo build --release --locked`):

   ```bash
   sudo install -m 0755 keepasswm-syncd /usr/local/bin/keepasswm-syncd
   ```

2. **Create a dedicated unprivileged user and private vault directory:**

   ```bash
   sudo useradd --system --create-home --shell /usr/sbin/nologin keepasswm-sync
   sudo install -d -m 0700 -o keepasswm-sync -g keepasswm-sync /var/lib/keepasswm-sync
   sudo install -d -m 0700 -o keepasswm-sync -g keepasswm-sync /home/keepasswm-sync/.ssh
   ```

3. **Authorize each device's SSH public key** in `/home/keepasswm-sync/.ssh/authorized_keys` (owned by `keepasswm-sync`, mode `0600`):

   ```text
   restrict ssh-ed25519 AAAA... desktop-device
   restrict ssh-ed25519 AAAA... android-device
   ```

   *(Optionally bind the command per key with `restrict,command="/usr/local/bin/keepasswm-syncd --data-dir /var/lib/keepasswm-sync"` if you do not use a `Match User` `ForceCommand` block.)*

4. **Restrict the account in `/etc/ssh/sshd_config.d/keepasswm-sync.conf`** (note that `sshd` overrides `authorized_keys` `command=` when `ForceCommand` is set):

   ```sshdconfig
   Match User keepasswm-sync
       ForceCommand /usr/local/bin/keepasswm-syncd --data-dir /var/lib/keepasswm-sync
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

   Reload OpenSSH (`sudo sshd -t && sudo systemctl reload sshd`) and keep SSH reachable only on your LAN or WireGuard interface.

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

`keepasswm-syncd` speaks the length-prefixed Protocol Buffers (`proto3`) `kpwm-sync-v1` protocol (`[4-byte big-endian u32 header length][Protobuf frame][optional exact raw .kdbx body]`) defined in [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core) (`proto/sync_v1.proto` and `crates/sync_protocol`).

## Companion Repositories

- Core library & sync protocol: [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core)
- Desktop app: [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop)
- Android app: [`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android)
- Browser extension: [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension)

## License

Licensed under the GNU General Public License v3.0 — see [LICENSE](LICENSE).
