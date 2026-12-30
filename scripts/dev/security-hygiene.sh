#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

allow_local_path=0
self_test=0
while [[ $# -gt 0 ]]; do
    case "$1" in
    --allow-local-path)
        allow_local_path=1
        shift
        ;;
    --self-test)
        self_test=1
        shift
        ;;
    -h | --help)
        cat <<'EOF'
Usage: ./scripts/dev/security-hygiene.sh [--allow-local-path] [--self-test]

Runs deterministic static security and repository-invariant hygiene checks:
  - Parses ALL .github/workflows/*.yml and *.yaml files via PyYAML (`yaml.safe_load`) for:
      * 40-char SHA-pinned `uses:` actions (including inline flow maps and reusable jobs)
      * No `pull_request` workflow requesting any write permission (`write` or `write-all`)
      * No `pull_request_target` / `issue_comment` / `workflow_run` workflow checking out PR or `workflow_run.head_*` refs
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

PYTHON_BIN=""
for candidate in python3 /usr/bin/python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import yaml' >/dev/null 2>&1; then
        PYTHON_BIN="$candidate"
        break
    fi
done
if [[ -z "$PYTHON_BIN" ]]; then
    echo "FAIL [security-hygiene]: PyYAML (python3-yaml) is required to parse .github/workflows/*.yml" >&2
    exit 1
fi

"$PYTHON_BIN" - "$allow_local_path" "$self_test" <<'PY'
import glob
import pathlib
import re
import subprocess
import sys
import yaml

allow_local_path = sys.argv[1] == "1"
self_test = sys.argv[2] == "1"
failures: list[str] = []


def fail(msg: str) -> None:
    print(f"FAIL [security-hygiene]: {msg}", file=sys.stderr)
    failures.append(msg)


sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
pr_head_ref_re = re.compile(
    r"github\.event\.pull_request\.head|github\.head_ref|refs/pull/"
)
workflow_run_head_re = re.compile(r"github\.event\.workflow_run\.head_")
git_checkout_wf_head_re = re.compile(
    r"\bgit\b[^\n]*\b(?:checkout|fetch|switch|reset)\b[^\n]*github\.event\.workflow_run\.head_"
)


def extract_triggers(doc: dict) -> set[str]:
    """Extract top-level workflow trigger names from parsed YAML (handling YAML 1.1 `on` -> True)."""
    on_val = None
    for key, val in doc.items():
        if key == "on" or key is True:
            on_val = val
            break
    if isinstance(on_val, str):
        return {on_val}
    if isinstance(on_val, list):
        return {str(item) for item in on_val if isinstance(item, str)}
    if isinstance(on_val, dict):
        return {str(k) for k in on_val.keys()}
    return set()


def check_permissions_no_write(perms: object, context: str) -> list[str]:
    errs: list[str] = []
    if perms is None:
        return errs
    if isinstance(perms, str):
        if perms.strip().lower() == "write-all":
            errs.append(
                f"{context}: pull_request workflow must not request elevated write permissions ({perms})"
            )
    elif isinstance(perms, dict):
        for scope, level in perms.items():
            if isinstance(level, str) and level.strip().lower() == "write":
                errs.append(
                    f"{context}: pull_request workflow must not request elevated write permissions ({scope}: {level})"
                )
    else:
        errs.append(
            f"{context}: unexpected permissions structure ({type(perms).__name__})"
        )
    return errs


def iter_strings(obj: object):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_strings(item)


def audit_workflow_yaml(wf: str, text: str) -> list[str]:
    errs: list[str] = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"{wf}: invalid YAML ({exc})"]

    if not isinstance(doc, dict):
        return [f"{wf}: workflow document must be a YAML mapping"]

    triggers = extract_triggers(doc)
    is_pull_request = "pull_request" in triggers
    is_privileged = bool(
        triggers.intersection({"pull_request_target", "issue_comment", "workflow_run"})
    )

    if is_pull_request:
        errs.extend(check_permissions_no_write(doc.get("permissions"), f"{wf} (top-level)"))

    jobs = doc.get("jobs")
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue

            if is_pull_request:
                errs.extend(
                    check_permissions_no_write(
                        job.get("permissions"), f"{wf} (job '{job_id}')"
                    )
                )

            # 1a (job-level reusable workflow `uses:`).
            if "uses" in job:
                ref = job["uses"]
                if not isinstance(ref, str) or (
                    not ref.startswith("./") and not sha_pin_re.match(ref.strip())
                ):
                    errs.append(
                        f"{wf} (job '{job_id}'): action/workflow '{ref}' is not pinned to a 40-char commit SHA"
                    )

            steps = job.get("steps")
            if not isinstance(steps, list):
                continue

            for idx, step in enumerate(steps, start=1):
                if not isinstance(step, dict):
                    continue
                step_ctx = f"{wf} (job '{job_id}', step {idx})"

                # 1a (step-level `uses:`, including inline flow maps `- {uses: ...}`).
                uses_ref = None
                if "uses" in step:
                    ref = step["uses"]
                    if not isinstance(ref, str) or (
                        not ref.startswith("./") and not sha_pin_re.match(ref.strip())
                    ):
                        errs.append(
                            f"{step_ctx}: action '{ref}' is not pinned to a 40-char commit SHA"
                        )
                    elif isinstance(ref, str):
                        uses_ref = ref.strip()

                # 1c (privileged workflow PR/workflow_run head checkout checks).
                if is_privileged:
                    with_map = step.get("with")
                    is_checkout = bool(
                        uses_ref
                        and (
                            uses_ref.startswith("actions/checkout@")
                            or uses_ref.startswith("actions/checkout/")
                        )
                    )
                    if is_checkout and isinstance(with_map, dict):
                        for input_key in ("ref", "repository"):
                            val = with_map.get(input_key)
                            if val is None:
                                continue
                            val_str = str(val)
                            if pr_head_ref_re.search(val_str) or workflow_run_head_re.search(
                                val_str
                            ):
                                errs.append(
                                    f"{step_ctx}: privileged workflow checkout must never target PR/workflow_run head ({input_key}: {val_str})"
                                )

                    if with_map is not None:
                        for s in iter_strings(with_map):
                            if pr_head_ref_re.search(s):
                                errs.append(
                                    f"{step_ctx}: privileged workflow step inputs must never reference PR head refs"
                                )

                    run_script = step.get("run")
                    if isinstance(run_script, str):
                        if pr_head_ref_re.search(run_script) or git_checkout_wf_head_re.search(
                            run_script
                        ):
                            errs.append(
                                f"{step_ctx}: privileged workflow run script must never check out PR/workflow_run head refs"
                            )

    return errs


def run_self_tests() -> None:
    pinned_checkout = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
    must_fail_cases = {
        "workflow_run_checkout_head_sha": f"""
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
jobs:
  bad:
    runs-on: ubuntu-24.04
    permissions: {{ contents: write }}
    steps:
      - uses: {pinned_checkout}
        with:
          ref: ${{{{ github.event.workflow_run.head_sha }}}}
""",
        "workflow_run_checkout_head_repo": f"""
on: [workflow_run]
jobs:
  bad:
    runs-on: ubuntu-24.04
    steps:
      - uses: {pinned_checkout}
        with:
          repository: ${{{{ github.event.workflow_run.head_repository.full_name }}}}
""",
        "flow_on_pull_request_write_all": f"""
on: {{ pull_request: {{ branches: [main] }} }}
permissions: write-all
jobs:
  bad:
    runs-on: ubuntu-24.04
    steps:
      - uses: {pinned_checkout}
""",
        "flow_on_pull_request_job_flow_write": f"""
on: {{ pull_request: {{}} }}
jobs:
  bad:
    runs-on: ubuntu-24.04
    permissions: {{ contents: write }}
    steps:
      - uses: {pinned_checkout}
""",
        "inline_map_unpinned_uses": """
on: push
jobs:
  bad:
    runs-on: ubuntu-24.04
    steps:
      - {uses: actions/checkout@v4}
""",
        "unpinned_reusable_job_uses": """
on: push
jobs:
  call:
    uses: org/repo/.github/workflows/ci.yml@main
""",
    }

    for name, content in must_fail_cases.items():
        errs = audit_workflow_yaml(f"self-test:{name}", content)
        if not errs:
            raise AssertionError(f"self-test '{name}' unexpectedly passed")

    valid_workflow_run = """
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions: {}
jobs:
  preview:
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - env:
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
          HEAD_BRANCH: ${{ github.event.workflow_run.head_branch }}
        run: echo "$HEAD_SHA"
"""
    valid_errs = audit_workflow_yaml("self-test:valid_workflow_run", valid_workflow_run)
    if valid_errs:
        raise AssertionError(f"valid workflow_run failed: {valid_errs}")

    print(
        f"PASS [security-hygiene --self-test]: verified {len(must_fail_cases)} rejection cases and 1 valid workflow_run case."
    )


if self_test:
    run_self_tests()
    sys.exit(0)

# 1. Dynamic scan of ALL GitHub Actions workflow files (never a hardcoded list).
workflow_paths = sorted(
    set(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))
)
if not workflow_paths:
    fail("No workflow files found under .github/workflows/")

for wf in workflow_paths:
    text = pathlib.Path(wf).read_text(encoding="utf-8")
    for err in audit_workflow_yaml(wf, text):
        fail(err)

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
