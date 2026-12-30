//! End-to-end integration tests for `scripts/keepasswm-server-update.sh`.
//!
//! Spins up an ephemeral loopback HTTP/1.1 release server serving real `.tar.gz`
//! archives and `SHA256SUMS` manifests, then runs `sh scripts/keepasswm-server-update.sh`
//! across stable releases, PR previews, idempotent re-runs, `--check`, `--rollback`,
//! `--reconnect`, checksum/archive failures, symlink refusal, and input validation.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tempfile::TempDir;

const SERVER_BIN: &str = env!("CARGO_BIN_EXE_keepasswm-server");

fn updater_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/keepasswm-server-update.sh")
}

fn current_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => panic!("unsupported test architecture: {other}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[derive(Clone)]
enum RouteResponse {
    Ok(Vec<u8>),
    Redirect(String),
}

struct MockReleaseServer {
    base_url: String,
    shutdown: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    addr: std::net::SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl MockReleaseServer {
    fn start(routes: BTreeMap<String, RouteResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback http listener");
        listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let addr = listener.local_addr().expect("listener addr");
        let base_url = format!("http://{addr}/releases");
        let shutdown = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));

        let shutdown_bg = Arc::clone(&shutdown);
        let requests_bg = Arc::clone(&requests);
        let thread = thread::spawn(move || {
            while !shutdown_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        requests_bg.fetch_add(1, Ordering::Relaxed);
                        handle_http_client(stream, &routes);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url,
            shutdown,
            requests,
            addr,
            thread: Some(thread),
        }
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Drop for MockReleaseServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn handle_http_client(mut stream: TcpStream, routes: &BTreeMap<String, RouteResponse>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let request_line = {
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        // Drain request headers until blank line.
        loop {
            let mut hdr = String::new();
            match reader.read_line(&mut hdr) {
                Ok(0) | Err(_) => break,
                Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                Ok(_) => {}
            }
        }
        line
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let is_head = method == "HEAD";

    match routes.get(path) {
        Some(RouteResponse::Ok(body)) => {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if !is_head {
                let _ = stream.write_all(body);
            }
        }
        Some(RouteResponse::Redirect(location)) => {
            let header = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes());
        }
        None => {
            let header = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes());
        }
    }
    let _ = stream.flush();
}

/// Builds a `.tar.gz` containing an executable `keepasswm-server` script plus `README.md` and `LICENSE`.
fn build_tarball_from_bytes(bin_bytes: &[u8]) -> Vec<u8> {
    let stage = TempDir::new().expect("tempdir for tarball");
    let bin_path = stage.path().join("keepasswm-server");
    fs::write(&bin_path, bin_bytes).expect("write fake binary");
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).expect("chmod binary");
    fs::write(stage.path().join("README.md"), b"readme\n").expect("write README");
    fs::write(stage.path().join("LICENSE"), b"gpl3\n").expect("write LICENSE");

    let tar_path = stage.path().join("archive.tar.gz");
    let status = Command::new("tar")
        .arg("-C")
        .arg(stage.path())
        .arg("-czf")
        .arg(&tar_path)
        .arg("keepasswm-server")
        .arg("README.md")
        .arg("LICENSE")
        .status()
        .expect("run tar");
    assert!(status.success(), "tar archive creation failed");
    fs::read(&tar_path).expect("read tarball")
}

fn fake_server_script(version: &str) -> Vec<u8> {
    format!(
        "#!/bin/sh\nif [ \"${{1:-}}\" = \"--version\" ]; then\n  printf 'keepasswm-server %s\\n' '{version}'\n  exit 0\nfi\nexit 0\n"
    )
    .into_bytes()
}

fn add_release_routes(
    routes: &mut BTreeMap<String, RouteResponse>,
    tag: &str,
    tarball_bytes: &[u8],
    sums_override: Option<Vec<u8>>,
) {
    let arch = current_arch();
    let tarball_name = format!("keepasswm-server-{tag}-linux-{arch}.tar.gz");
    let sums = sums_override.unwrap_or_else(|| {
        format!("{}  {}\n", sha256_hex(tarball_bytes), tarball_name).into_bytes()
    });

    routes.insert(
        format!("/releases/tag/{tag}"),
        RouteResponse::Ok(b"ok\n".to_vec()),
    );
    routes.insert(
        format!("/releases/download/{tag}/{tarball_name}"),
        RouteResponse::Ok(tarball_bytes.to_vec()),
    );
    routes.insert(
        format!("/releases/download/{tag}/SHA256SUMS"),
        RouteResponse::Ok(sums),
    );
}

fn run_updater(
    install_path: &Path,
    base_url: Option<&str>,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new("sh");
    cmd.arg(updater_script_path())
        .arg("--install-path")
        .arg(install_path);
    if let Some(url) = base_url {
        cmd.arg("--base-url")
            .arg(url)
            .arg("--allow-insecure-test-http");
    }
    cmd.args(extra_args)
        .env_remove("SUDO_UID")
        .env_remove("SUDO_USER")
        .env_remove("SUDO_GID")
        .env_remove("SUDO_COMMAND")
        .env_remove("DOAS_USER")
        .env_remove("PKEXEC_UID");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("execute updater script")
}

#[test]
fn fresh_install_latest_stable_follows_redirect() {
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/latest".to_owned(),
        RouteResponse::Redirect("/releases/tag/v0.2.0".to_owned()),
    );
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    let out = run_updater(&install_path, Some(&server.base_url), &[], &[]);
    assert!(
        out.status.success(),
        "updater failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("not installed -> keepasswm-server 0.2.0 (v0.2.0"),
        "unexpected stdout: {stdout}"
    );
    assert!(install_path.is_file());
    assert_eq!(
        fs::metadata(&install_path).expect("metadata").mode() & 0o777,
        0o755
    );
    assert!(
        !install_dir.path().join("keepasswm-server.prev").exists(),
        "fresh install should not create .prev"
    );

    let ver = Command::new(&install_path)
        .arg("--version")
        .output()
        .expect("run installed binary");
    assert!(ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        "keepasswm-server 0.2.0"
    );
}

#[test]
fn idempotent_rerun_skips_rewrite_and_force_overrides() {
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    let first = run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[]);
    assert!(first.status.success());
    let inode_before = fs::metadata(&install_path).expect("meta before").ino();

    let second = run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[]);
    assert!(second.status.success());
    let stdout_second = String::from_utf8_lossy(&second.stdout);
    assert!(
        stdout_second.contains("Already up to date"),
        "expected Already up to date, got: {stdout_second}"
    );
    let inode_after = fs::metadata(&install_path).expect("meta after").ino();
    assert_eq!(
        inode_before, inode_after,
        "idempotent re-run must not rewrite binary"
    );

    // --force replaces atomically (new inode) without creating a redundant same-hash .prev.
    let forced = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--force", "v0.2.0"],
        &[],
    );
    assert!(forced.status.success());
    assert!(
        !install_dir.path().join("keepasswm-server.prev").exists(),
        "--force with identical SHA-256 must not create a same-version .prev"
    );
    let inode_forced = fs::metadata(&install_path).expect("meta forced").ino();
    assert_ne!(inode_before, inode_forced, "--force should atomically swap");
}

#[test]
fn pr_preview_install_and_rollback() {
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let tar_pr42 = build_tarball_from_bytes(&fake_server_script("0.2.0-pr.42"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    add_release_routes(&mut routes, "pr-42", &tar_pr42, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");
    let prev_path = install_dir.path().join("keepasswm-server.prev");

    // 1. Install stable v0.2.0.
    let stable = run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[]);
    assert!(stable.status.success());

    // 2. Install PR #42 preview.
    let preview = run_updater(&install_path, Some(&server.base_url), &["--pr", "42"], &[]);
    assert!(
        preview.status.success(),
        "pr preview install failed: {}",
        String::from_utf8_lossy(&preview.stderr)
    );
    assert!(prev_path.is_file(), "backup .prev must be saved on upgrade");
    let ver_after_pr = Command::new(&install_path)
        .arg("--version")
        .output()
        .expect("run pr binary");
    assert_eq!(
        String::from_utf8_lossy(&ver_after_pr.stdout).trim(),
        "keepasswm-server 0.2.0-pr.42"
    );

    // 3. Roll back atomically to v0.2.0 (no network needed).
    let rollback = run_updater(&install_path, None, &["--rollback"], &[]);
    assert!(
        rollback.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    let rollback_stdout = String::from_utf8_lossy(&rollback.stdout);
    assert!(
        rollback_stdout.contains("Rolled back") && rollback_stdout.contains("0.2.0"),
        "unexpected rollback stdout: {rollback_stdout}"
    );
    let ver_after_rollback = Command::new(&install_path)
        .arg("--version")
        .output()
        .expect("run rolled-back binary");
    assert_eq!(
        String::from_utf8_lossy(&ver_after_rollback.stdout).trim(),
        "keepasswm-server 0.2.0"
    );
}

#[test]
fn checksum_mismatch_rejected_leaves_existing_binary_untouched() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_bad = build_tarball_from_bytes(&fake_server_script("0.9.9-tampered"));
    let arch = current_arch();
    let bad_sums = format!(
        "{}  keepasswm-server-v0.9.9-linux-{arch}.tar.gz\n",
        "0".repeat(64)
    )
    .into_bytes();

    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.9.9", &tar_bad, Some(bad_sums));
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    let bytes_before = fs::read(&install_path).expect("read existing");
    let inode_before = fs::metadata(&install_path).expect("meta before").ino();

    let failed = run_updater(&install_path, Some(&server.base_url), &["v0.9.9"], &[]);
    assert!(!failed.status.success(), "tampered tarball must fail");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("SHA-256 verification failed"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(fs::read(&install_path).expect("read after"), bytes_before);
    assert_eq!(
        fs::metadata(&install_path).expect("meta after").ino(),
        inode_before
    );
}

#[test]
fn missing_checksum_entry_rejected_leaves_existing_binary_untouched() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let wrong_arch = if current_arch() == "x86_64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let missing_sums = format!(
        "{}  keepasswm-server-v0.2.0-linux-{wrong_arch}.tar.gz\n",
        sha256_hex(&tar_v020)
    )
    .into_bytes();

    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, Some(missing_sums));
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    let bytes_before = fs::read(&install_path).expect("read existing");

    let failed = run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[]);
    assert!(
        !failed.status.success(),
        "missing SHA256SUMS entry must fail closed"
    );
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("SHA256SUMS does not contain a unique valid entry"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(fs::read(&install_path).expect("read after"), bytes_before);
}

#[test]
fn invalid_and_traversal_tags_rejected_before_network_call() {
    let server = MockReleaseServer::start(BTreeMap::new());
    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    let bad_tag_cases: &[&[&str]] = &[
        &["../evil"],
        &["pr-1;id"],
        &["v1/../../x"],
        &["v1.0..0"],
        &["pr-0"],
        &["latest"],
        &["v1.0.0\nv2.0.0"],
        &["--pr", "0"],
        &["--pr", "1;id"],
        &["--pr", "../2"],
        &["--pr", "12\n34"],
        &["--pr", "2", "v0.1.0"],
        &["--nightly", "--pr", "2"],
        &["--pr", "2", "--nightly"],
        &["--nightly", "v0.1.0"],
        &["--nightly", "nightly"],
        &["--nightly", "--rollback"],
        &["--rollback", "--nightly"],
        &["--rollback", "v0.1.0"],
        &["--check", "--reconnect"],
        &["--nightly", "--check", "--reconnect"],
    ];

    for args in bad_tag_cases {
        let out = run_updater(&install_path, Some(&server.base_url), args, &[]);
        assert!(
            !out.status.success(),
            "expected rejection for args {args:?}, got success: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    assert_eq!(
        server.request_count(),
        0,
        "invalid inputs must be rejected before making any network request"
    );
}

#[test]
fn corrupt_or_failing_version_binary_rejected_leaves_existing_untouched() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_failing = build_tarball_from_bytes(b"#!/bin/sh\nexit 1\n");
    let tar_wrong_output = build_tarball_from_bytes(b"#!/bin/sh\necho 'not-keepasswm 1.0'\n");

    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.2.0", &tar_failing, None);
    add_release_routes(&mut routes, "v0.3.0", &tar_wrong_output, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    let bytes_before = fs::read(&install_path).expect("read existing");

    for bad_tag in ["v0.2.0", "v0.3.0"] {
        let out = run_updater(&install_path, Some(&server.base_url), &[bad_tag], &[]);
        assert!(
            !out.status.success(),
            "corrupt binary for {bad_tag} must be rejected"
        );
        assert_eq!(fs::read(&install_path).expect("read after"), bytes_before);
        assert!(
            !install_dir.path().join("keepasswm-server.prev").exists(),
            "failed pre-swap check must not touch .prev"
        );
    }
}

#[test]
fn check_dry_run_makes_zero_filesystem_changes() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    // Dry-run before install: nothing created.
    let check_empty = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "v0.1.0"],
        &[],
    );
    assert!(check_empty.status.success());
    let stdout_empty = String::from_utf8_lossy(&check_empty.stdout);
    assert!(stdout_empty.contains("Installed: not installed"));
    assert!(stdout_empty.contains("Status:    update available"));
    assert!(!install_path.exists());

    // Install v0.1.0.
    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    let inode_v010 = fs::metadata(&install_path).expect("meta v010").ino();

    // Dry-run against same version -> already up to date, untouched.
    let check_same = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "v0.1.0"],
        &[],
    );
    assert!(check_same.status.success());
    assert!(String::from_utf8_lossy(&check_same.stdout).contains("already up to date"));
    assert_eq!(
        fs::metadata(&install_path).expect("meta same").ino(),
        inode_v010
    );

    // Dry-run against newer version -> update available, still untouched.
    let check_new = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "v0.2.0"],
        &[],
    );
    assert!(check_new.status.success());
    assert!(String::from_utf8_lossy(&check_new.stdout).contains("update available"));
    assert_eq!(
        fs::metadata(&install_path).expect("meta new").ino(),
        inode_v010
    );
    assert!(!install_dir.path().join("keepasswm-server.prev").exists());
}

#[test]
fn https_required_by_default_and_sudo_overrides_blocked() {
    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    // Plaintext HTTP rejected without --allow-insecure-test-http.
    let no_flag = Command::new("sh")
        .arg(updater_script_path())
        .arg("--install-path")
        .arg(&install_path)
        .arg("--base-url")
        .arg("http://127.0.0.1:9/releases")
        .arg("v0.1.0")
        .env_remove("SUDO_UID")
        .env_remove("SUDO_USER")
        .output()
        .expect("run updater");
    assert!(!no_flag.status.success());
    assert!(String::from_utf8_lossy(&no_flag.stderr).contains("HTTPS is required"));

    // Remote HTTP rejected even WITH --allow-insecure-test-http.
    let remote_http = Command::new("sh")
        .arg(updater_script_path())
        .arg("--install-path")
        .arg(&install_path)
        .arg("--base-url")
        .arg("http://example.com/releases")
        .arg("--allow-insecure-test-http")
        .arg("v0.1.0")
        .env_remove("SUDO_UID")
        .env_remove("SUDO_USER")
        .output()
        .expect("run updater");
    assert!(!remote_http.status.success());
    assert!(String::from_utf8_lossy(&remote_http.stderr).contains("loopback hosts"));

    // Under sudo/doas/pkexec, test/path/URL override flags are refused.
    for (env_key, env_val) in [
        ("SUDO_USER", "admin"),
        ("DOAS_USER", "admin"),
        ("PKEXEC_UID", "1000"),
    ] {
        for flag_args in [
            vec!["--base-url", "https://example.com/releases"],
            vec!["--install-path", "/tmp/evil"],
            vec!["--allow-insecure-test-http"],
        ] {
            let out = Command::new("sh")
                .arg(updater_script_path())
                .args(&flag_args)
                .env_remove("SUDO_UID")
                .env_remove("SUDO_USER")
                .env_remove("DOAS_USER")
                .env_remove("PKEXEC_UID")
                .env(env_key, env_val)
                .output()
                .expect("run updater under privilege elevation");
            assert!(
                !out.status.success(),
                "{env_key} override should be blocked for {flag_args:?}"
            );
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains("disabled when invoked via sudo/doas/pkexec")
            );
        }
    }
}

#[test]
fn symlink_install_path_and_tarball_symlink_rejected() {
    let install_dir = TempDir::new().expect("install dir");
    let outside = install_dir.path().join("outside-target");
    fs::write(&outside, b"untouched").expect("write outside");
    let link_path = install_dir.path().join("keepasswm-server");
    symlink(&outside, &link_path).expect("create symlink");

    let out = run_updater(
        &link_path,
        Some("https://127.0.0.1:1/releases"),
        &["v0.1.0"],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
    assert_eq!(fs::read(&outside).expect("read outside"), b"untouched");

    // Tarball whose `keepasswm-server` member is a symlink must be rejected.
    let tar_stage = TempDir::new().expect("tar stage");
    symlink("/bin/sh", tar_stage.path().join("keepasswm-server")).expect("tar symlink");
    let sym_tar_path = tar_stage.path().join("sym.tar.gz");
    assert!(
        Command::new("tar")
            .arg("-C")
            .arg(tar_stage.path())
            .arg("-czf")
            .arg(&sym_tar_path)
            .arg("keepasswm-server")
            .status()
            .expect("create symlink tarball")
            .success()
    );
    let sym_tar_bytes = fs::read(&sym_tar_path).expect("read sym tar");
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.4.0", &sym_tar_bytes, None);
    let server = MockReleaseServer::start(routes);

    let clean_install = install_dir.path().join("clean-keepasswm-server");
    let sym_out = run_updater(&clean_install, Some(&server.base_url), &["v0.4.0"], &[]);
    assert!(!sym_out.status.success());
    assert!(!clean_install.exists());
}

#[test]
fn reconnect_signals_running_keepasswm_server_after_swap() {
    let real_bin_bytes = fs::read(SERVER_BIN).expect("read compiled keepasswm-server binary");
    let tar_real = build_tarball_from_bytes(&real_bin_bytes);
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_real, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let data_dir = TempDir::new().expect("data dir");
    let install_path = install_dir.path().join("keepasswm-server");

    // Install real compiled ELF binary.
    let first = run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[]);
    assert!(
        first.status.success(),
        "initial real binary install failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Spawn the installed real binary so its /proc/<pid>/exe points to install_path.
    let mut running = Command::new(&install_path)
        .arg("--data-dir")
        .arg(data_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn installed keepasswm-server");

    // Wait briefly so the child exec'd and opened storage.
    thread::sleep(Duration::from_millis(150));
    assert!(
        running.try_wait().expect("poll running").is_none(),
        "keepasswm-server exited unexpectedly before --reconnect"
    );

    // Run updater with --force --reconnect; it atomically replaces the binary and sends SIGTERM.
    let updated = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--force", "--reconnect", "v0.1.0"],
        &[],
    );
    assert!(
        updated.status.success(),
        "reconnect update failed: {}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let stdout = String::from_utf8_lossy(&updated.stdout);
    assert!(
        stdout.contains("Reconnect: sent SIGTERM to 1 running keepasswm-server process(es)"),
        "unexpected reconnect output: {stdout}"
    );

    // Verify the running keepasswm-server terminated specifically from SIGTERM (signal 15).
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(st) = running.try_wait().expect("wait for signaled server") {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "running keepasswm-server did not terminate after --reconnect"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.signal(),
        Some(15),
        "expected SIGTERM (15), got {status:?}"
    );
}

#[test]
fn curlrc_in_home_is_ignored() {
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    let fake_home = TempDir::new().expect("fake home");
    let marker = fake_home.path().join("curlrc-was-loaded");
    // If curl loads .curlrc, `--proxy` to an unreachable port + `--output` marker breaks the run.
    let curlrc = format!(
        "proxy = \"http://127.0.0.1:1\"\noutput = \"{}\"\n",
        marker.display()
    );
    fs::write(fake_home.path().join(".curlrc"), curlrc).expect("write .curlrc");

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    let home_str = fake_home.path().to_str().expect("utf8 home path");
    let out = run_updater(
        &install_path,
        Some(&server.base_url),
        &["v0.2.0"],
        &[("HOME", home_str), ("CURL_HOME", home_str)],
    );
    assert!(
        out.status.success(),
        "updater should ignore .curlrc via curl -q: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !marker.exists(),
        ".curlrc output directive must never take effect"
    );
    assert!(install_path.is_file());
}

#[test]
fn check_dry_run_does_not_execute_downloaded_binary() {
    let probe_dir = TempDir::new().expect("probe dir");
    let marker = probe_dir.path().join("executed-during-check");
    let script = format!(
        "#!/bin/sh\ntouch '{}'\nprintf 'keepasswm-server 0.9.0\\n'\n",
        marker.display()
    )
    .into_bytes();
    let tar_probe = build_tarball_from_bytes(&script);

    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.9.0", &tar_probe, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    let out = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "v0.9.0"],
        &[],
    );
    assert!(
        out.status.success(),
        "--check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !marker.exists(),
        "--check dry-run must never execute the downloaded binary"
    );
    assert!(!install_path.exists());
}

#[test]
fn non_regular_install_or_prev_paths_rejected() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    // 1. Directory at .prev must cause upgrade to fail cleanly without touching installed binary.
    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");
    let prev_path = install_dir.path().join("keepasswm-server.prev");

    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    let v010_bytes = fs::read(&install_path).expect("read v0.1.0");
    fs::create_dir(&prev_path).expect("create dir at .prev");

    let upgrade_out = run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[]);
    assert!(!upgrade_out.status.success());
    assert!(
        String::from_utf8_lossy(&upgrade_out.stderr)
            .contains("Existing backup path is not a regular file")
    );
    assert_eq!(fs::read(&install_path).expect("read after"), v010_bytes);
    assert!(
        fs::read_dir(&prev_path)
            .expect("read .prev dir")
            .next()
            .is_none(),
        "no temp files should be moved into .prev directory"
    );

    // 2. Directory at install_path must cause --rollback to fail cleanly with zero temp files inside.
    let rb_dir = TempDir::new().expect("rollback dir");
    let rb_install = rb_dir.path().join("keepasswm-server");
    let rb_prev = rb_dir.path().join("keepasswm-server.prev");
    fs::create_dir(&rb_install).expect("create dir at install_path");
    fs::write(&rb_prev, fake_server_script("0.1.0")).expect("write .prev");
    fs::set_permissions(&rb_prev, fs::Permissions::from_mode(0o755)).expect("chmod .prev");

    let rb_out = run_updater(&rb_install, None, &["--rollback"], &[]);
    assert!(!rb_out.status.success());
    assert!(
        String::from_utf8_lossy(&rb_out.stderr).contains("Existing path is not a regular file")
    );
    assert!(
        fs::read_dir(&rb_install)
            .expect("read install dir")
            .next()
            .is_none(),
        "no staged rollback file should leak inside directory"
    );
}

#[test]
fn auto_release_wm_tag_works_end_to_end() {
    let tar_wm12 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_wm13 = build_tarball_from_bytes(&fake_server_script("0.1.0 (wm.13)"));

    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/latest".to_owned(),
        RouteResponse::Redirect("/releases/tag/v0.1.0-wm.12".to_owned()),
    );
    add_release_routes(&mut routes, "v0.1.0-wm.12", &tar_wm12, None);
    add_release_routes(&mut routes, "v0.1.0-wm.13", &tar_wm13, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    // 1. Fresh install via /releases/latest resolving to auto-release tag v0.1.0-wm.12.
    let latest_out = run_updater(&install_path, Some(&server.base_url), &[], &[]);
    assert!(
        latest_out.status.success(),
        "latest auto-release install failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&latest_out.stdout),
        String::from_utf8_lossy(&latest_out.stderr)
    );
    let latest_stdout = String::from_utf8_lossy(&latest_out.stdout);
    assert!(
        latest_stdout.contains("not installed -> keepasswm-server 0.1.0 (v0.1.0-wm.12"),
        "unexpected stdout: {latest_stdout}"
    );

    // 2. Explicit pinned auto-release tag is idempotent when already installed.
    let pinned_same = run_updater(
        &install_path,
        Some(&server.base_url),
        &["v0.1.0-wm.12"],
        &[],
    );
    assert!(pinned_same.status.success());
    assert!(
        String::from_utf8_lossy(&pinned_same.stdout).contains("Already up to date"),
        "expected Already up to date for pinned v0.1.0-wm.12"
    );

    // 3. Dry-run --check and explicit upgrade to newer auto-release tag v0.1.0-wm.13.
    let check_next = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "v0.1.0-wm.13"],
        &[],
    );
    assert!(check_next.status.success());
    assert!(String::from_utf8_lossy(&check_next.stdout).contains("Status:    update available"));

    let upgrade_next = run_updater(
        &install_path,
        Some(&server.base_url),
        &["v0.1.0-wm.13"],
        &[],
    );
    assert!(
        upgrade_next.status.success(),
        "pinned v0.1.0-wm.13 upgrade failed: {}",
        String::from_utf8_lossy(&upgrade_next.stderr)
    );
    let ver = Command::new(&install_path)
        .arg("--version")
        .output()
        .expect("run upgraded binary");
    assert!(ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        "keepasswm-server 0.1.0 (wm.13)"
    );
}

#[test]
fn nightly_flag_and_tag_work_end_to_end() {
    let tar_stable = build_tarball_from_bytes(&fake_server_script("0.1.0 (5db1385)"));
    let tar_nightly_1 = build_tarball_from_bytes(&fake_server_script("0.1.0 (a1b2c3d)"));

    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/latest".to_owned(),
        RouteResponse::Redirect("/releases/tag/v0.1.0".to_owned()),
    );
    add_release_routes(&mut routes, "v0.1.0", &tar_stable, None);
    add_release_routes(&mut routes, "nightly", &tar_nightly_1, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");

    // 1. Install stable v0.1.0 first.
    let stable = run_updater(&install_path, Some(&server.base_url), &[], &[]);
    assert!(
        stable.status.success(),
        "stable install failed: {}",
        String::from_utf8_lossy(&stable.stderr)
    );

    // 2. Dry-run --check --nightly reports update available without changing binary.
    let check_nightly = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--check", "--nightly"],
        &[],
    );
    assert!(check_nightly.status.success());
    let check_stdout = String::from_utf8_lossy(&check_nightly.stdout);
    assert!(
        check_stdout.contains("Target:    nightly")
            && check_stdout.contains("Status:    update available"),
        "unexpected --check --nightly stdout: {check_stdout}"
    );

    // 3. Upgrade to rolling nightly via --nightly shows distinct commit SHAs in version diff.
    let nightly_out = run_updater(&install_path, Some(&server.base_url), &["--nightly"], &[]);
    assert!(
        nightly_out.status.success(),
        "--nightly install failed: {}",
        String::from_utf8_lossy(&nightly_out.stderr)
    );
    let nightly_stdout = String::from_utf8_lossy(&nightly_out.stdout);
    assert!(
        nightly_stdout.contains(
            "keepasswm-server 0.1.0 (5db1385) -> keepasswm-server 0.1.0 (a1b2c3d) (nightly,"
        ),
        "unexpected --nightly stdout: {nightly_stdout}"
    );

    // 4. Positional `nightly` tag is accepted and idempotent when already up to date.
    let positional_nightly = run_updater(&install_path, Some(&server.base_url), &["nightly"], &[]);
    assert!(positional_nightly.status.success());
    assert!(
        String::from_utf8_lossy(&positional_nightly.stdout).contains("Already up to date"),
        "expected Already up to date for positional nightly tag"
    );

    // 5. Rolling nightly update (new binary published under the same `nightly` tag).
    let tar_nightly_2 = build_tarball_from_bytes(&fake_server_script("0.1.0 (f0e1d2c)"));
    let mut routes_next = BTreeMap::new();
    add_release_routes(&mut routes_next, "nightly", &tar_nightly_2, None);
    let server_next = MockReleaseServer::start(routes_next);

    let nightly_upgrade = run_updater(
        &install_path,
        Some(&server_next.base_url),
        &["--nightly"],
        &[],
    );
    assert!(
        nightly_upgrade.status.success(),
        "rolling --nightly upgrade failed: {}",
        String::from_utf8_lossy(&nightly_upgrade.stderr)
    );
    let upgrade_stdout = String::from_utf8_lossy(&nightly_upgrade.stdout);
    assert!(
        upgrade_stdout.contains(
            "keepasswm-server 0.1.0 (a1b2c3d) -> keepasswm-server 0.1.0 (f0e1d2c) (nightly,"
        ),
        "unexpected rolling --nightly stdout: {upgrade_stdout}"
    );

    // 6. /releases/latest redirecting to `nightly` must still be rejected as non-stable.
    let mut bad_latest_routes = BTreeMap::new();
    bad_latest_routes.insert(
        "/releases/latest".to_owned(),
        RouteResponse::Redirect("/releases/tag/nightly".to_owned()),
    );
    bad_latest_routes.insert(
        "/releases/tag/nightly".to_owned(),
        RouteResponse::Ok(b"ok\n".to_vec()),
    );
    let bad_latest_server = MockReleaseServer::start(bad_latest_routes);
    let bad_latest = run_updater(&install_path, Some(&bad_latest_server.base_url), &[], &[]);
    assert!(!bad_latest.status.success());
    assert!(
        String::from_utf8_lossy(&bad_latest.stderr).contains("non-stable tag 'nightly'"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_latest.stderr)
    );
}

#[test]
fn force_same_sha_preserves_previous_rollback_copy() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_v020 = build_tarball_from_bytes(&fake_server_script("0.2.0"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "v0.2.0", &tar_v020, None);
    let server = MockReleaseServer::start(routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");
    let prev_path = install_dir.path().join("keepasswm-server.prev");

    // 1. Install v0.1.0, then upgrade to v0.2.0 so .prev holds v0.1.0.
    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.1.0"], &[])
            .status
            .success()
    );
    assert!(
        run_updater(&install_path, Some(&server.base_url), &["v0.2.0"], &[])
            .status
            .success()
    );
    let prev_bytes_before = fs::read(&prev_path).expect("read .prev before --force");
    let inode_before = fs::metadata(&install_path).expect("meta before").ino();

    // 2. --force reinstalling identical v0.2.0 swaps install_path without clobbering .prev.
    let forced = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--force", "v0.2.0"],
        &[],
    );
    assert!(
        forced.status.success(),
        "--force reinstall failed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_ne!(
        fs::metadata(&install_path).expect("meta after").ino(),
        inode_before,
        "--force should still atomically replace the installed binary"
    );
    assert_eq!(
        fs::read(&prev_path).expect("read .prev after --force"),
        prev_bytes_before,
        "--force on identical SHA-256 must preserve the earlier .prev rollback copy"
    );

    // 3. --rollback must restore v0.1.0 (not v0.2.0).
    let rollback = run_updater(&install_path, None, &["--rollback"], &[]);
    assert!(
        rollback.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    let ver = Command::new(&install_path)
        .arg("--version")
        .output()
        .expect("run rolled-back binary");
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        "keepasswm-server 0.1.0"
    );
}

/// Builds an isolated `PATH` directory containing symlinks to only the non-privilege-drop
/// POSIX utilities required by `keepasswm-server-update.sh`, plus a mocked `id` reporting UID 0.
fn build_root_mock_path_dir() -> TempDir {
    let bin_dir = TempDir::new().expect("mock bin dir");
    let host_path = std::env::var_os("PATH").expect("host PATH");
    let search_dirs: Vec<PathBuf> = std::env::split_paths(&host_path).collect();

    for tool in [
        "sh",
        "curl",
        "tar",
        "gzip",
        "sha256sum",
        "mktemp",
        "awk",
        "grep",
        "uname",
        "dirname",
        "basename",
        "head",
        "cat",
        "chmod",
        "mv",
        "rm",
        "mkdir",
        "readlink",
    ] {
        let found = search_dirs
            .iter()
            .map(|dir| dir.join(tool))
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| panic!("required host tool not found in PATH: {tool}"));
        symlink(&found, bin_dir.path().join(tool)).expect("symlink host tool");
    }

    let fake_id = bin_dir.path().join("id");
    fs::write(
        &fake_id,
        "#!/bin/sh\nif [ \"${1:-}\" = \"-u\" ]; then\n  printf '0\\n'\n  exit 0\nfi\nexit 1\n",
    )
    .expect("write fake id");
    fs::set_permissions(&fake_id, fs::Permissions::from_mode(0o755)).expect("chmod fake id");
    bin_dir
}

fn write_mock_tool(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, body).expect("write mock tool");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod mock tool");
}

#[test]
fn root_probes_use_setpriv_for_install_upgrade_and_rollback() {
    let tar_v010 = build_tarball_from_bytes(&fake_server_script("0.1.0"));
    let tar_pr7 = build_tarball_from_bytes(&fake_server_script("0.1.0-pr.7"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "v0.1.0", &tar_v010, None);
    add_release_routes(&mut routes, "pr-7", &tar_pr7, None);
    let server = MockReleaseServer::start(routes);

    let bin_dir = build_root_mock_path_dir();
    let log_file = bin_dir.path().join("setpriv.log");
    write_mock_tool(
        bin_dir.path(),
        "setpriv",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n",
            log_file.display()
        ),
    );

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");
    let path_env = bin_dir.path().to_str().expect("utf8 path");

    // Fresh install of v0.1.0 -> 2 probes (staged + installed).
    let fresh = run_updater(
        &install_path,
        Some(&server.base_url),
        &["v0.1.0"],
        &[("PATH", path_env)],
    );
    assert!(
        fresh.status.success(),
        "root setpriv fresh install failed: {}",
        String::from_utf8_lossy(&fresh.stderr)
    );

    // Upgrade to --pr 7 -> 3 probes (installed v0.1.0 + staged pr-7 + swapped pr-7).
    let upgrade = run_updater(
        &install_path,
        Some(&server.base_url),
        &["--pr", "7"],
        &[("PATH", path_env)],
    );
    assert!(
        upgrade.status.success(),
        "root setpriv --pr 7 failed: {}",
        String::from_utf8_lossy(&upgrade.stderr)
    );

    // Rollback -> 3 probes (.prev + current installed + restored installed).
    let rollback = run_updater(&install_path, None, &["--rollback"], &[("PATH", path_env)]);
    assert!(
        rollback.status.success(),
        "root setpriv rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );

    let logged = fs::read_to_string(&log_file).expect("read setpriv log");
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(
        lines.len(),
        8,
        "expected all 8 version probes (2 fresh + 3 upgrade + 3 rollback) to use setpriv, got:\n{logged}"
    );
    for line in &lines {
        assert!(
            line.starts_with("--reuid=65534 --regid=65534 --clear-groups --no-new-privs -- ")
                && line.ends_with(" --version"),
            "unexpected setpriv invocation: {line}"
        );
    }
}

#[test]
fn root_probes_fallback_to_runuser_and_su() {
    let tar_pr7 = build_tarball_from_bytes(&fake_server_script("0.1.0-pr.7"));
    let mut routes = BTreeMap::new();
    add_release_routes(&mut routes, "pr-7", &tar_pr7, None);
    let server = MockReleaseServer::start(routes);

    // 1. When `setpriv` is absent, UID 0 falls back to `runuser -u nobody -- <bin> --version`.
    {
        let bin_dir = build_root_mock_path_dir();
        let log_file = bin_dir.path().join("runuser.log");
        write_mock_tool(
            bin_dir.path(),
            "runuser",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n",
                log_file.display()
            ),
        );

        let install_dir = TempDir::new().expect("install dir");
        let install_path = install_dir.path().join("keepasswm-server");
        let path_env = bin_dir.path().to_str().expect("utf8 path");

        let out = run_updater(
            &install_path,
            Some(&server.base_url),
            &["--pr", "7"],
            &[("PATH", path_env)],
        );
        assert!(
            out.status.success(),
            "root runuser fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let logged = fs::read_to_string(&log_file).expect("read runuser log");
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 runuser probes, got:\n{logged}");
        for line in &lines {
            assert!(
                line.starts_with("-u nobody -- ") && line.ends_with(" --version"),
                "unexpected runuser invocation: {line}"
            );
        }
    }

    // 2. When `setpriv` and `runuser` are absent, UID 0 falls back to `su` without path interpolation.
    {
        let bin_dir = build_root_mock_path_dir();
        let log_file = bin_dir.path().join("su.log");
        write_mock_tool(
            bin_dir.path(),
            "su",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" != \"-s\" ] || [ \"$2\" != \"/bin/sh\" ] || [ \"$3\" != \"--\" ] || [ \"$4\" != \"nobody\" ] || [ \"$5\" != \"-c\" ]; then\n  exit 2\nfi\nshift 5\ncmd=\"$1\"\nshift\nexec /bin/sh -c \"$cmd\" \"$@\"\n",
                log_file.display()
            ),
        );

        let install_dir = TempDir::new().expect("install dir");
        let install_path = install_dir.path().join("keepasswm-server");
        let path_env = bin_dir.path().to_str().expect("utf8 path");

        let out = run_updater(
            &install_path,
            Some(&server.base_url),
            &["--pr", "7"],
            &[("PATH", path_env)],
        );
        assert!(
            out.status.success(),
            "root su fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let logged = fs::read_to_string(&log_file).expect("read su log");
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 su probes, got:\n{logged}");
        for line in &lines {
            assert!(
                line.starts_with("-s /bin/sh -- nobody -c exec \"$1\" --version sh "),
                "unexpected su invocation: {line}"
            );
        }
    }
}

#[test]
fn root_probes_fail_closed_without_privilege_drop_helper() {
    let bin_dir = build_root_mock_path_dir();
    let marker = bin_dir.path().join("ran-as-root");
    let probe_bin = format!(
        "#!/bin/sh\ntouch '{}'\nprintf 'keepasswm-server 0.9.9\\n'\n",
        marker.display()
    )
    .into_bytes();
    let tar_probe = build_tarball_from_bytes(&probe_bin);
    let mut fail_routes = BTreeMap::new();
    add_release_routes(&mut fail_routes, "pr-9", &tar_probe, None);
    let fail_server = MockReleaseServer::start(fail_routes);

    let install_dir = TempDir::new().expect("install dir");
    let install_path = install_dir.path().join("keepasswm-server");
    let path_env = bin_dir.path().to_str().expect("utf8 path");

    // Install path must fail closed without executing the downloaded PR binary.
    let out = run_updater(
        &install_path,
        Some(&fail_server.base_url),
        &["--pr", "9"],
        &[("PATH", path_env)],
    );
    assert!(
        !out.status.success(),
        "UID 0 without privilege-drop helper must fail closed"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Refusing to execute binary as root"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !marker.exists(),
        "downloaded binary must never execute when privilege drop is unavailable"
    );
    assert!(
        !install_path.exists(),
        "install path must remain untouched on fail-closed"
    );

    // Rollback path must also fail closed without executing .prev as root.
    let prev_path = install_dir.path().join("keepasswm-server.prev");
    fs::write(&prev_path, &probe_bin).expect("write .prev");
    fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o755)).expect("chmod .prev");

    let rb_out = run_updater(&install_path, None, &["--rollback"], &[("PATH", path_env)]);
    assert!(
        !rb_out.status.success(),
        "UID 0 rollback without privilege-drop helper must fail closed"
    );
    assert!(String::from_utf8_lossy(&rb_out.stderr).contains("Refusing to execute binary as root"));
    assert!(
        !marker.exists(),
        ".prev binary must never execute as root when privilege drop is unavailable"
    );
}
