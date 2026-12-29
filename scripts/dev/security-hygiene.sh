#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

allow_local_path=0
while [[ $# -gt 0 ]]; do
    case "$1" in
    --allow-local-path)
        allow_local_path=1
        shift
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/security-hygiene.sh [--allow-local-path]

Runs deterministic static security and repository-invariant hygiene checks:
  - Scans ALL .github/workflows/*.yml and *.yaml files dynamically for:
      * 40-char SHA-pinned `uses:` actions
      * No `pull_request` workflow requesting any write permission (`write` or `write-all`)
      * No `pull_request_target` / `issue_comment` / `workflow_run` workflow checking out PR head refs
  - Enforces `#![forbid(unsafe_code)]` and zero `unsafe` blocks in `src/`
  - Enforces single storage choke point (`src/storage.rs` owns all vault/lock/backup FS I/O)
  - Rejects tracked private keys, keystores, vault files, or compiled ELF/Mach-O/PE binaries
  - Rejects local relative `path = "../"` dependencies in `Cargo.toml` (unless --allow-local-path)
EOF
        exit 0
        ;;
    *)
        echo "Unknown argument: $1" >&2
        exit 2
        ;;
    esac
done

python3 - "$allow_local_path" <<'PY'
import glob
import pathlib
import re
import subprocess
import sys

allow_local_path = sys.argv[1] == "1"
failures: list[str] = []


def fail(msg: str) -> None:
    print(f"FAIL [security-hygiene]: {msg}", file=sys.stderr)
    failures.append(msg)


# 1. Dynamic scan of ALL GitHub Actions workflow files (never a hardcoded list).
workflow_paths = sorted(
    set(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))
)
if not workflow_paths:
    fail("No workflow files found under .github/workflows/")

sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*(.+?)\s*$")
# Catch any permission scope set to `write` (block or flow mapping, quoted or unquoted)
# or `permissions: write-all` inside pull_request workflows.
any_write_perm_re = re.compile(
    r"""(?:\bpermissions\s*:\s*['"]?write-all['"]?\b|['"]?[A-Za-z0-9_-]+['"]?\s*:\s*['"]?write['"]?(?:\s*[,}]|\s*$))"""
)
pr_head_checkout_re = re.compile(
    r"github\.event\.pull_request\.head|github\.head_ref|refs/pull/"
)


def parse_workflow_triggers(text: str) -> set[str]:
    """Extract event trigger names declared under top-level `on:` in a GitHub Actions YAML file."""
    triggers: set[str] = set()
    lines = text.splitlines()
    in_on = False
    on_indent = 0
    child_indent: int | None = None

    for raw in lines:
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.strip()

        if not in_on:
            m = re.match(r'^"?on"?\s*:\s*(.*)$', content)
            if indent == 0 and m:
                rest = m.group(1).strip()
                if rest:
                    rest = rest.strip("[]")
                    for item in rest.split(","):
                        tok = item.strip().strip("\"'")
                        if tok:
                            triggers.add(tok)
                else:
                    in_on = True
                    on_indent = indent
            continue

        if indent <= on_indent:
            break

        if child_indent is None:
            child_indent = indent

        if indent == child_indent:
            if content.startswith("- "):
                tok = content[2:].strip().strip("\"'")
                if tok:
                    triggers.add(tok)
            else:
                m_key = re.match(r'^"?([A-Za-z0-9_]+)"?\s*:', content)
                if m_key:
                    triggers.add(m_key.group(1))
    return triggers


for wf in workflow_paths:
    text = pathlib.Path(wf).read_text(encoding="utf-8")
    triggers = parse_workflow_triggers(text)

    # 1a. Every `uses:` action must be pinned to a full 40-char lowercase hex commit SHA.
    for lineno, raw in enumerate(text.splitlines(), start=1):
        code = raw.split("#", 1)[0].rstrip()
        m_uses = uses_re.match(code)
        if not m_uses:
            continue
        ref = m_uses.group(1).strip().strip("\"'")
        if ref.startswith("./"):
            continue
        if not sha_pin_re.match(ref):
            fail(f"{wf}:{lineno}: action '{ref}' is not pinned to a 40-char commit SHA")

    # 1b. No `pull_request` workflow may request any write permission (block or flow mapping).
    if "pull_request" in triggers:
        in_permissions_block = False
        perm_indent = 0
        for lineno, raw in enumerate(text.splitlines(), start=1):
            code = raw.split("#", 1)[0].rstrip()
            if not code.strip():
                continue
            indent = len(code) - len(code.lstrip(" "))
            stripped = code.strip()
            if re.match(r'^"?permissions"?\s*:', stripped):
                if any_write_perm_re.search(stripped):
                    fail(
                        f"{wf}:{lineno}: pull_request workflow must not request elevated write permissions ({stripped})"
                    )
                in_permissions_block = stripped.endswith(":")
                perm_indent = indent
                continue
            if in_permissions_block:
                if indent <= perm_indent:
                    in_permissions_block = False
                elif any_write_perm_re.search(stripped):
                    fail(
                        f"{wf}:{lineno}: pull_request workflow must not request elevated write permissions ({stripped})"
                    )

    # 1c. Privileged event workflows must never check out PR head/merge refs.
    if triggers.intersection({"pull_request_target", "issue_comment", "workflow_run"}):
        for lineno, raw in enumerate(text.splitlines(), start=1):
            code = raw.split("#", 1)[0]
            if pr_head_checkout_re.search(code):
                fail(
                    f"{wf}:{lineno}: privileged workflow must never reference/checkout PR head refs"
                )

# 2. Enforce `#![forbid(unsafe_code)]` and zero `unsafe` blocks in `src/`.
cargo_toml = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
if 'unsafe_code = "forbid"' not in cargo_toml:
    fail('Cargo.toml must enforce `unsafe_code = "forbid"` under [lints.rust]')

if not allow_local_path and re.search(r'path\s*=\s*"\.\./', cargo_toml):
    fail("Cargo.toml must not contain local relative `path = \"../...\"` dependencies")

for root_rs in ("src/lib.rs", "src/main.rs"):
    content = pathlib.Path(root_rs).read_text(encoding="utf-8")
    if "#![forbid(unsafe_code)]" not in content:
        fail(f"{root_rs} must declare `#![forbid(unsafe_code)]`")

for rs_path in sorted(pathlib.Path("src").rglob("*.rs")):
    content = rs_path.read_text(encoding="utf-8")
    for lineno, line in enumerate(content.splitlines(), start=1):
        code = line.split("//", 1)[0]
        if re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)", code):
            fail(f"{rs_path}:{lineno}: unsafe Rust code is forbidden in keepasswm-server")

# 3. Single storage choke point invariant: only `src/storage.rs` may perform direct vault/lock/backup FS I/O.
forbidden_fs_outside_storage = re.compile(
    r"\b(?:std::fs::(?:read|write|open|remove|rename|copy|create_dir|hard_link|symlink|metadata|symlink_metadata|canonicalize|read_dir|set_permissions)|File::(?:open|create)|std::os::unix::fs|OpenOptions|openat2?|renameat(?:_with)?|unlinkat|linkat|mkdirat|symlinkat|statat|flock|fchmod|Dir::)\b"
)
cfg_test_mod_re = re.compile(r"^#\[cfg\(test\)\]\s*$")

for rs_path in sorted(pathlib.Path("src").rglob("*.rs")):
    if rs_path.as_posix() == "src/storage.rs":
        continue
    lines = rs_path.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        if cfg_test_mod_re.match(line):
            # Stop at top-level `#[cfg(test)]` module at end of file.
            if lineno < len(lines) and lines[lineno].lstrip().startswith("mod "):
                break
        code = line.split("//", 1)[0]
        if forbidden_fs_outside_storage.search(code):
            fail(
                f"{rs_path}:{lineno}: direct filesystem I/O outside src/storage.rs violates single storage choke point ({code.strip()})"
            )

# 4. Ensure no private keys, keystores, vault blobs, or compiled binaries are tracked or staged.
ls_files = subprocess.run(
    ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
    capture_output=True,
    text=True,
    check=True,
).stdout.splitlines()
forbidden_suffixes = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".kdbx")
binary_magics = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
for rel in ls_files:
    lower = rel.lower()
    if lower.endswith(forbidden_suffixes) or rel.endswith("id_ed25519") or rel.endswith("id_rsa"):
        fail(f"Sensitive key/vault artifact present in working tree: {rel}")
    p = pathlib.Path(rel)
    if p.is_file():
        head = p.read_bytes()[:4]
        if any(head.startswith(magic) for magic in binary_magics):
            fail(f"Compiled binary present in repository tree: {rel}")

if failures:
    sys.exit(1)

print(
    f"PASS [security-hygiene]: scanned {len(workflow_paths)} workflow(s), src/ unsafe & storage-chokepoint invariants, and {len(ls_files)} repository files with 0 violations."
)
PY
