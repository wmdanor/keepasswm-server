#!/bin/sh
# Non-interactive updater for keepasswm-server (stable releases, rolling nightly,
# pinned tags, PR previews, atomic same-filesystem rollback, and optional SIGTERM reconnect).
set -eu
umask 077

DEFAULT_BASE_URL="https://github.com/wmdanor/keepasswm-server/releases"
DEFAULT_INSTALL_PATH="/usr/local/bin/keepasswm-server"
BIN_NAME="keepasswm-server"

BASE_URL="$DEFAULT_BASE_URL"
INSTALL_PATH="$DEFAULT_INSTALL_PATH"
TARGET_TAG=""
PR_NUMBER=""
NIGHTLY=0
ROLLBACK=0
RECONNECT=0
CHECK_ONLY=0
FORCE=0
ALLOW_INSECURE_HTTP=0

TMPDIR_WORK=""
PREV_STAGE=""
NEW_STAGE=""

is_privileged_elevation() {
    [ -n "${SUDO_UID:-}${SUDO_USER:-}${DOAS_USER:-}${PKEXEC_UID:-}" ]
}

# Clear caller-influenced TLS/config overrides when invoked via sudo/doas/pkexec.
if is_privileged_elevation; then
    unset CURL_HOME XDG_CONFIG_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR
fi

cleanup() {
    if [ -n "$PREV_STAGE" ]; then
        rm -f -- "$PREV_STAGE" 2>/dev/null || true
    fi
    if [ -n "$NEW_STAGE" ]; then
        rm -f -- "$NEW_STAGE" 2>/dev/null || true
    fi
    if [ -n "$TMPDIR_WORK" ]; then
        rm -rf -- "$TMPDIR_WORK" 2>/dev/null || true
    fi
}

trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

die() {
    printf 'keepasswm-server-update: error: %s\n' "$1" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: keepasswm-server-update [OPTIONS] [TAG]

Install or update keepasswm-server non-interactively from GitHub Releases.

Arguments:
  TAG                          Optional exact release tag (e.g. v0.1.0, nightly, or pr-2).
                               Omit to install the latest stable release.

Options:
  --nightly                    Install rolling nightly prerelease from main (tag nightly)
  --pr <N>                     Install PR #<N> preview prerelease (tag pr-<N>)
  --rollback                   Atomically restore <install-path>.prev
  --reconnect                  Send SIGTERM to running keepasswm-server processes after swap
  --check                      Dry-run: verify target release vs installed binary without changes
  --force                      Reinstall even when SHA-256 matches the installed binary
  --install-path <PATH>        Override binary path (default: /usr/local/bin/keepasswm-server)
  --base-url <URL>             Override releases base URL (HTTPS required by default)
  --allow-insecure-test-http   Allow plaintext http:// on loopback hosts (for automated tests only)
  -h, --help                   Show this help message and exit
EOF
}

has_control_or_newline() {
    case "$1" in
        *"
"* | *"$(printf '\r')"*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

validate_pr_number() {
    val="$1"
    if [ -z "$val" ] || has_control_or_newline "$val"; then
        die "Invalid PR number: must be a positive integer"
    fi
    if ! printf '%s\n' "$val" | LC_ALL=C grep -Eq '^[1-9][0-9]*$'; then
        die "Invalid PR number '${val}': must be digits only (no leading zero)"
    fi
}

validate_tag() {
    val="$1"
    if [ -z "$val" ] || has_control_or_newline "$val"; then
        die "Invalid release tag: empty or contains control characters"
    fi
    case "$val" in
        *..* | */* | *\\*)
            die "Invalid release tag '${val}': path separators and '..' are forbidden"
            ;;
    esac
    if ! printf '%s\n' "$val" | LC_ALL=C grep -Eq '^(v[0-9A-Za-z._-]+|pr-[1-9][0-9]*|nightly)$'; then
        die "Invalid release tag '${val}': expected v<version>, nightly, or pr-<N>"
    fi
}

validate_install_path() {
    val="$1"
    if [ -z "$val" ] || has_control_or_newline "$val"; then
        die "Invalid --install-path: empty or contains control characters"
    fi
    case "$val" in
        /*) ;;
        *) die "Invalid --install-path '${val}': must be an absolute path" ;;
    esac
    case "$val" in
        / | */ | */. | */./* | */.. | */..*)
            die "Invalid --install-path '${val}': must be a canonical file path"
            ;;
    esac
}

validate_base_url() {
    val="$1"
    if [ -z "$val" ] || has_control_or_newline "$val"; then
        die "Invalid --base-url: empty or contains control characters"
    fi
    # Strip a single trailing slash for consistent URL joining.
    case "$val" in
        */) val="${val%/}" ;;
    esac
    if printf '%s\n' "$val" | LC_ALL=C grep -Eq '[[:space:]?#]'; then
        die "Invalid --base-url: whitespace, '?', and '#' are not allowed"
    fi
    if [ "$ALLOW_INSECURE_HTTP" -eq 1 ]; then
        if ! printf '%s\n' "$val" | LC_ALL=C grep -Eq '^(https://[^[:space:]]+|http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?)$'; then
            die "Invalid --base-url '${val}': --allow-insecure-test-http only permits http:// on loopback hosts"
        fi
    else
        if ! printf '%s\n' "$val" | LC_ALL=C grep -Eq '^https://[^[:space:]]+$'; then
            die "Invalid --base-url '${val}': HTTPS is required"
        fi
    fi
    BASE_URL="$val"
}

run_curl() {
    # `-q` MUST be the very first argument so curl ignores any caller ~/.curlrc.
    if [ "$ALLOW_INSECURE_HTTP" -eq 1 ]; then
        curl -q -fsSL \
            --proto '=http,https' \
            --proto-redir '=http,https' \
            --max-redirs 5 \
            --connect-timeout 15 \
            --max-time 120 \
            "$@"
    else
        curl -q -fsSL \
            --proto '=https' \
            --proto-redir '=https' \
            --tlsv1.2 \
            --max-redirs 5 \
            --connect-timeout 15 \
            --max-time 120 \
            "$@"
    fi
}

short_sha() {
    printf '%.12s' "$1"
}

check_required_tools() {
    for tool in id curl tar sha256sum mktemp awk grep; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            die "Required tool not found in PATH: ${tool}"
        fi
    done
    if [ "$RECONNECT" -eq 1 ] && ! command -v readlink >/dev/null 2>&1; then
        die "Required tool not found in PATH: readlink"
    fi
}

PROBE_RUNNER=""

# Never execute downloaded or target binaries as root during --version probes.
# When effective UID is 0, drop privileges via setpriv, runuser, or su, or fail closed.
configure_probe_runner() {
    euid="$(id -u)" || die "Failed to determine effective UID"
    case "$euid" in
        0)
            if command -v setpriv >/dev/null 2>&1; then
                PROBE_RUNNER="setpriv"
            elif command -v runuser >/dev/null 2>&1; then
                PROBE_RUNNER="runuser"
            elif command -v su >/dev/null 2>&1; then
                PROBE_RUNNER="su"
            else
                die "Refusing to execute binary as root: setpriv, runuser, or su is required to drop privileges"
            fi
            ;;
        *[!0-9]* | "")
            die "Failed to determine numeric effective UID: ${euid}"
            ;;
        *)
            PROBE_RUNNER="direct"
            ;;
    esac
}

run_version_probe() {
    probe_bin="$1"
    case "$PROBE_RUNNER" in
        direct)
            "$probe_bin" --version
            ;;
        setpriv)
            setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- "$probe_bin" --version
            ;;
        runuser)
            runuser -u nobody -- "$probe_bin" --version
            ;;
        su)
            su -s /bin/sh -- nobody -c 'exec "$1" --version' sh "$probe_bin"
            ;;
        *)
            die "Refusing to execute binary probe: uninitialized privilege-drop runner"
            ;;
    esac
}

detect_platform() {
    os_name="$(uname -s)"
    if [ "$os_name" != "Linux" ]; then
        die "Unsupported operating system: ${os_name} (Linux required)"
    fi
    arch_raw="$(uname -m)"
    case "$arch_raw" in
        x86_64 | amd64) ARCH="x86_64" ;;
        aarch64 | arm64) ARCH="aarch64" ;;
        *) die "Unsupported architecture: ${arch_raw} (expected x86_64 or aarch64)" ;;
    esac
}

reconnect_running_servers() {
    real_dir="$(cd "$INSTALL_DIR" && pwd -P)"
    real_path="${real_dir}/${INSTALL_BASE}"
    signaled=0

    for proc_dir in /proc/[0-9]*; do
        [ -d "$proc_dir" ] || continue
        pid="${proc_dir#/proc/}"
        [ "$pid" = "$$" ] && continue
        exe="$(readlink "$proc_dir/exe" 2>/dev/null || true)"
        case "$exe" in
            "$real_path" | "$real_path (deleted)" | "$INSTALL_PATH" | "$INSTALL_PATH (deleted)")
                if kill -TERM "$pid" 2>/dev/null; then
                    signaled=$((signaled + 1))
                fi
                ;;
        esac
    done

    printf 'Reconnect: sent SIGTERM to %d running %s process(es)\n' "$signaled" "$BIN_NAME"
}

verify_binary_version() {
    bin_path="$1"
    ver_out="$(run_version_probe "$bin_path" 2>&1)" || die "Binary failed --version check: ${bin_path}"
    ver_line="$(printf '%s\n' "$ver_out" | head -n 1)"
    case "$ver_line" in
        "${BIN_NAME} "*)
            printf '%s' "$ver_line"
            ;;
        *)
            die "Unexpected --version output from ${bin_path}: ${ver_line}"
            ;;
    esac
}

get_installed_version() {
    if ver_raw="$(run_version_probe "$1" 2>/dev/null)"; then
        ver_first="$(printf '%s\n' "$ver_raw" | head -n 1)"
        if [ -n "$ver_first" ]; then
            printf '%s' "$ver_first"
            return 0
        fi
    fi
    printf 'unknown'
}

# Parse command-line arguments.
end_opts=0
while [ "$#" -gt 0 ]; do
    if [ "$end_opts" -eq 0 ]; then
        case "$1" in
            -h | --help)
                usage
                exit 0
                ;;
            --nightly)
                NIGHTLY=1
                shift
                continue
                ;;
            --pr)
                [ "$#" -ge 2 ] || die "--pr requires a pull request number"
                [ -z "$PR_NUMBER" ] || die "--pr may only be specified once"
                PR_NUMBER="$2"
                shift 2
                continue
                ;;
            --pr=*)
                [ -z "$PR_NUMBER" ] || die "--pr may only be specified once"
                PR_NUMBER="${1#--pr=}"
                shift
                continue
                ;;
            --rollback)
                ROLLBACK=1
                shift
                continue
                ;;
            --reconnect)
                RECONNECT=1
                shift
                continue
                ;;
            --check)
                CHECK_ONLY=1
                shift
                continue
                ;;
            --force)
                FORCE=1
                shift
                continue
                ;;
            --install-path)
                [ "$#" -ge 2 ] || die "--install-path requires a path argument"
                if is_privileged_elevation; then
                    die "--install-path is disabled when invoked via sudo/doas/pkexec"
                fi
                INSTALL_PATH="$2"
                shift 2
                continue
                ;;
            --install-path=*)
                if is_privileged_elevation; then
                    die "--install-path is disabled when invoked via sudo/doas/pkexec"
                fi
                INSTALL_PATH="${1#--install-path=}"
                shift
                continue
                ;;
            --base-url)
                [ "$#" -ge 2 ] || die "--base-url requires a URL argument"
                if is_privileged_elevation; then
                    die "--base-url is disabled when invoked via sudo/doas/pkexec"
                fi
                BASE_URL="$2"
                shift 2
                continue
                ;;
            --base-url=*)
                if is_privileged_elevation; then
                    die "--base-url is disabled when invoked via sudo/doas/pkexec"
                fi
                BASE_URL="${1#--base-url=}"
                shift
                continue
                ;;
            --allow-insecure-test-http)
                if is_privileged_elevation; then
                    die "--allow-insecure-test-http is disabled when invoked via sudo/doas/pkexec"
                fi
                ALLOW_INSECURE_HTTP=1
                shift
                continue
                ;;
            --)
                end_opts=1
                shift
                continue
                ;;
            -*)
                die "Unknown option: $1 (try --help)"
                ;;
        esac
    fi

    if [ -n "$TARGET_TAG" ]; then
        die "Unexpected extra argument: $1"
    fi
    TARGET_TAG="$1"
    shift
done

# Validate option combinations and inputs before any network or filesystem writes.
validate_install_path "$INSTALL_PATH"
INSTALL_DIR="$(dirname "$INSTALL_PATH")"
INSTALL_BASE="$(basename "$INSTALL_PATH")"
PREV_PATH="${INSTALL_PATH}.prev"

if [ "$ROLLBACK" -eq 1 ]; then
    if [ -n "$PR_NUMBER" ] || [ "$NIGHTLY" -eq 1 ] || [ -n "$TARGET_TAG" ] || [ "$CHECK_ONLY" -eq 1 ] || [ "$FORCE" -eq 1 ]; then
        die "--rollback cannot be combined with TAG, --nightly, --pr, --check, or --force"
    fi
else
    if [ "$CHECK_ONLY" -eq 1 ] && { [ "$RECONNECT" -eq 1 ] || [ "$FORCE" -eq 1 ]; }; then
        die "--check cannot be combined with --reconnect or --force"
    fi
    if [ "$NIGHTLY" -eq 1 ] && { [ -n "$PR_NUMBER" ] || [ -n "$TARGET_TAG" ]; }; then
        die "Cannot combine --nightly with --pr or a positional TAG"
    fi
    if [ -n "$PR_NUMBER" ] && [ -n "$TARGET_TAG" ]; then
        die "Cannot combine --pr with a positional TAG"
    fi
    if [ "$NIGHTLY" -eq 1 ]; then
        TARGET_TAG="nightly"
    elif [ -n "$PR_NUMBER" ]; then
        validate_pr_number "$PR_NUMBER"
        TARGET_TAG="pr-${PR_NUMBER}"
    elif [ -n "$TARGET_TAG" ]; then
        validate_tag "$TARGET_TAG"
    fi
    validate_base_url "$BASE_URL"
fi

[ -d "$INSTALL_DIR" ] || die "Install directory does not exist: ${INSTALL_DIR}"
[ ! -L "$INSTALL_PATH" ] || die "Refusing to operate on symlink: ${INSTALL_PATH}"

if [ "$ROLLBACK" -eq 1 ]; then
    for tool in id sha256sum mktemp awk; do
        command -v "$tool" >/dev/null 2>&1 || die "Required tool not found in PATH: ${tool}"
    done
    if [ "$RECONNECT" -eq 1 ] && ! command -v readlink >/dev/null 2>&1; then
        die "Required tool not found in PATH: readlink"
    fi
    configure_probe_runner
    [ ! -L "$PREV_PATH" ] || die "Refusing to operate on symlink backup: ${PREV_PATH}"
    [ -f "$PREV_PATH" ] || die "No backup binary found at ${PREV_PATH}"
    if [ -e "$INSTALL_PATH" ]; then
        [ -f "$INSTALL_PATH" ] || die "Existing path is not a regular file: ${INSTALL_PATH}"
    fi

    prev_version="$(verify_binary_version "$PREV_PATH")"
    prev_sha="$(sha256sum "$PREV_PATH" | awk '{print $1}')"

    old_version="not installed"
    if [ -f "$INSTALL_PATH" ]; then
        old_version="$(get_installed_version "$INSTALL_PATH")"
    fi

    NEW_STAGE="$(mktemp "${INSTALL_DIR}/.${INSTALL_BASE}.rollback.XXXXXX")"
    cat "$PREV_PATH" > "$NEW_STAGE"
    chmod 0755 "$NEW_STAGE"
    mv -f "$NEW_STAGE" "$INSTALL_PATH"
    NEW_STAGE=""

    verify_binary_version "$INSTALL_PATH" >/dev/null
    printf 'Rolled back %s: %s -> %s (sha256:%s)\n' \
        "$INSTALL_PATH" "$old_version" "$prev_version" "$(short_sha "$prev_sha")"

    if [ "$RECONNECT" -eq 1 ]; then
        reconnect_running_servers
    fi
    exit 0
fi

check_required_tools
configure_probe_runner
detect_platform

# Resolve latest stable release tag via GitHub's standard HTTP redirect (no JSON parsing).
if [ -z "$TARGET_TAG" ]; then
    effective_url="$(run_curl -I -o /dev/null -w '%{url_effective}' -- "${BASE_URL}/latest")" \
        || die "Failed to resolve latest release from ${BASE_URL}/latest"

    expected_prefix="${BASE_URL}/tag/"
    case "$effective_url" in
        "${expected_prefix}"*)
            resolved_tag="${effective_url#"$expected_prefix"}"
            resolved_tag="${resolved_tag%/}"
            ;;
        *)
            die "No stable release found at ${BASE_URL}/latest (resolved to ${effective_url}; use --nightly or --pr <N> for a prerelease)"
            ;;
    esac

    validate_tag "$resolved_tag"
    case "$resolved_tag" in
        v*) ;;
        *) die "Latest release redirect resolved to non-stable tag '${resolved_tag}'" ;;
    esac
    TARGET_TAG="$resolved_tag"
fi

TARBALL_NAME="${BIN_NAME}-${TARGET_TAG}-linux-${ARCH}.tar.gz"
DOWNLOAD_BASE="${BASE_URL}/download/${TARGET_TAG}"

TMPDIR_WORK="$(mktemp -d)"
run_curl -o "${TMPDIR_WORK}/SHA256SUMS" -- "${DOWNLOAD_BASE}/SHA256SUMS" \
    || die "Failed to download ${DOWNLOAD_BASE}/SHA256SUMS"
run_curl -o "${TMPDIR_WORK}/${TARBALL_NAME}" -- "${DOWNLOAD_BASE}/${TARBALL_NAME}" \
    || die "Failed to download ${DOWNLOAD_BASE}/${TARBALL_NAME}"

# Strictly match the exact expected tarball filename in SHA256SUMS (portable across mawk/gawk/BusyBox awk).
expected_hash="$(LC_ALL=C awk -v target="$TARBALL_NAME" '
    {
        sub(/\r$/, "")
        h = substr($0, 1, 64)
        sep = substr($0, 65, 2)
        if (length(h) == 64 && h ~ /^[0-9a-fA-F]+$/ && (sep == "  " || sep == " *") && substr($0, 67) == target) {
            count++
            hash = tolower(h)
        }
    }
    END {
        if (count == 1) {
            print hash
        }
    }
' "${TMPDIR_WORK}/SHA256SUMS")"

if [ -z "$expected_hash" ]; then
    die "SHA256SUMS does not contain a unique valid entry for ${TARBALL_NAME}"
fi

printf '%s  %s\n' "$expected_hash" "$TARBALL_NAME" > "${TMPDIR_WORK}/expected.sha256"
if ! (cd "$TMPDIR_WORK" && sha256sum -c expected.sha256 >/dev/null 2>&1); then
    die "SHA-256 verification failed for ${TARBALL_NAME}"
fi

# Inspect tarball members and verify the unique keepasswm-server entry is a regular file before extracting.
tar_list="$(tar -tzf "${TMPDIR_WORK}/${TARBALL_NAME}")" \
    || die "Failed to read tarball ${TARBALL_NAME}"
bin_member="$(printf '%s\n' "$tar_list" | LC_ALL=C awk -v bin="$BIN_NAME" '
    $0 == bin || $0 == ("./" bin) {
        count++
        found = $0
    }
    END {
        if (count == 1) {
            print found
        }
    }
')"

if [ -z "$bin_member" ]; then
    die "Tarball ${TARBALL_NAME} does not contain a unique '${BIN_NAME}' entry"
fi

tar_meta="$(tar -tvzf "${TMPDIR_WORK}/${TARBALL_NAME}" "$bin_member")" \
    || die "Failed to inspect tarball entry ${bin_member}"
case "$tar_meta" in
    -*) ;;
    *) die "Refusing non-regular tarball entry for ${bin_member}" ;;
esac

mkdir -p "${TMPDIR_WORK}/extract"
tar -xzof "${TMPDIR_WORK}/${TARBALL_NAME}" -C "${TMPDIR_WORK}/extract" "$bin_member"

extracted_bin="${TMPDIR_WORK}/extract/${BIN_NAME}"
if [ -L "$extracted_bin" ] || [ ! -f "$extracted_bin" ] || [ ! -s "$extracted_bin" ]; then
    die "Extracted ${BIN_NAME} is missing, empty, or not a regular file"
fi

new_bin_sha="$(sha256sum "$extracted_bin" | awk '{print $1}')"

old_bin_sha=""
old_version="not installed"
if [ -e "$INSTALL_PATH" ]; then
    [ -f "$INSTALL_PATH" ] || die "Existing path is not a regular file: ${INSTALL_PATH}"
    old_bin_sha="$(sha256sum "$INSTALL_PATH" | awk '{print $1}')"
    old_version="$(get_installed_version "$INSTALL_PATH")"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    if [ -n "$old_bin_sha" ]; then
        printf 'Installed: %s (sha256:%s)\n' "$old_version" "$(short_sha "$old_bin_sha")"
    else
        printf 'Installed: not installed\n'
    fi
    printf 'Target:    %s (%s, sha256:%s)\n' \
        "$TARGET_TAG" "$ARCH" "$(short_sha "$new_bin_sha")"
    if [ -n "$old_bin_sha" ] && [ "$old_bin_sha" = "$new_bin_sha" ]; then
        printf 'Status:    already up to date\n'
    else
        printf 'Status:    update available\n'
    fi
    exit 0
fi

if [ -n "$old_bin_sha" ] && [ "$old_bin_sha" = "$new_bin_sha" ] && [ "$FORCE" -eq 0 ]; then
    printf 'Already up to date: %s (%s, sha256:%s)\n' \
        "$old_version" "$TARGET_TAG" "$(short_sha "$new_bin_sha")"
    exit 0
fi

# Stage the new binary on the target filesystem and verify --version BEFORE touching
# $INSTALL_PATH or $PREV_PATH (also works when /tmp is mounted noexec).
NEW_STAGE="$(mktemp "${INSTALL_DIR}/.${INSTALL_BASE}.new.XXXXXX")"
cat "$extracted_bin" > "$NEW_STAGE"
chmod 0755 "$NEW_STAGE"
new_version="$(verify_binary_version "$NEW_STAGE")"

# Atomic same-filesystem backup and swap.
# Preserve an existing .prev rollback copy when --force reinstalls identical bytes.
if [ -e "$INSTALL_PATH" ] && [ "$old_bin_sha" != "$new_bin_sha" ]; then
    [ ! -L "$PREV_PATH" ] || die "Refusing to overwrite symlink backup: ${PREV_PATH}"
    if [ -e "$PREV_PATH" ]; then
        [ -f "$PREV_PATH" ] || die "Existing backup path is not a regular file: ${PREV_PATH}"
    fi
    PREV_STAGE="$(mktemp "${INSTALL_DIR}/.${INSTALL_BASE}.prev.XXXXXX")"
    cat "$INSTALL_PATH" > "$PREV_STAGE"
    chmod 0755 "$PREV_STAGE"
    mv -f "$PREV_STAGE" "$PREV_PATH"
    PREV_STAGE=""
fi

mv -f "$NEW_STAGE" "$INSTALL_PATH"
NEW_STAGE=""

verify_binary_version "$INSTALL_PATH" >/dev/null
printf 'Updated %s: %s -> %s (%s, %s, sha256:%s)\n' \
    "$INSTALL_PATH" "$old_version" "$new_version" "$TARGET_TAG" "$ARCH" "$(short_sha "$new_bin_sha")"

if [ "$RECONNECT" -eq 1 ]; then
    reconnect_running_servers
fi
