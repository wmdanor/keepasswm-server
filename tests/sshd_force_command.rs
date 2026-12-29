//! Real OpenSSH `sshd` `ForceCommand` end-to-end integration test.
//!
//! Launches an ephemeral unprivileged `sshd` bound to `127.0.0.1`, connects two real `ssh`
//! clients using Ed25519 key auth + strict `known_hosts` verification, and tests `hello`,
//! `subscribe`, `put`, sub-second `changed` push, `get`, and `conflict` over real SSH.

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use keepasswm_core_sync_protocol::{
    BodyBytes, ClientRequest, ErrorCode, FRAME_PREFIX_LEN, PROTOCOL_VERSION, RequestId,
    ServerMessage, VaultHash, VaultName, VaultStat, decode_frame_prefix,
    decode_server_message_payload, encode_client_request,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_keepasswm-server");
const SSHD_PATH: &str = "/usr/sbin/sshd";

struct EphemeralSshd {
    child: Child,
}

impl Drop for EphemeralSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SshSyncClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl SshSyncClient {
    fn connect(
        port: u16,
        user: &str,
        client_key: &Path,
        known_hosts: &Path,
        attempted_remote_cmd: Option<&str>,
    ) -> Self {
        let mut cmd = Command::new("ssh");
        cmd.arg("-T")
            .arg("-p")
            .arg(port.to_string())
            .arg("-i")
            .arg(client_key)
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("PreferredAuthentications=publickey")
            .arg("-o")
            .arg("ConnectTimeout=5")
            .arg("-l")
            .arg(user)
            .arg("127.0.0.1");
        if let Some(remote_cmd) = attempted_remote_cmd {
            cmd.arg(remote_cmd);
        }

        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ssh client");
        let stdin = child.stdin.take().expect("ssh stdin");
        let stdout = BufReader::new(child.stdout.take().expect("ssh stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send_request(&mut self, req: &ClientRequest) {
        let frame = encode_client_request(req).expect("encode request");
        let stdin = self.stdin.as_mut().expect("ssh stdin open");
        stdin.write_all(&frame).expect("write ssh request");
        stdin.flush().expect("flush ssh stdin");
    }

    fn send_put(&mut self, id: u64, vault: &VaultName, expected: Option<VaultHash>, body: &[u8]) {
        let req = ClientRequest::Put {
            id: RequestId::new(id),
            vault: vault.clone(),
            expected_sha256: expected,
            body_bytes: BodyBytes::new(u64::try_from(body.len()).unwrap()).unwrap(),
        };
        let mut frame = encode_client_request(&req).expect("encode put header");
        frame.extend_from_slice(body);
        let stdin = self.stdin.as_mut().expect("ssh stdin open");
        stdin.write_all(&frame).expect("write ssh put");
        stdin.flush().expect("flush ssh stdin");
    }

    fn recv_message(&mut self) -> ServerMessage {
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        self.stdout
            .read_exact(&mut prefix)
            .expect("read ssh response frame prefix");
        let header_len = decode_frame_prefix(prefix).expect("valid ssh server frame prefix");
        let mut payload = vec![0u8; header_len];
        self.stdout
            .read_exact(&mut payload)
            .expect("read ssh response frame payload");
        decode_server_message_payload(&payload).expect("decode server message")
    }

    fn recv_get_body(&mut self, body_bytes: BodyBytes) -> Vec<u8> {
        let len = usize::try_from(body_bytes.get()).unwrap();
        let mut buf = vec![0u8; len];
        self.stdout.read_exact(&mut buf).expect("read ssh get body");
        buf
    }

    fn close_and_wait(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait ssh client")
    }
}

impl Drop for SshSyncClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sample_kdbx(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
    ];
    out.extend_from_slice(payload);
    out
}

fn sha256_hash(bytes: &[u8]) -> VaultHash {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    VaultHash::from_bytes(digest)
}

fn generate_ed25519_keypair(path: &Path) {
    let status = Command::new("ssh-keygen")
        .arg("-q")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(path)
        .status()
        .expect("run ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {}", path.display());
}

fn pick_free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn wait_for_sshd_port(port: u16, sshd: &mut Child) {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .expect("deadline overflow");
    while Instant::now() < deadline {
        if let Some(status) = sshd.try_wait().expect("poll sshd") {
            let mut stderr = String::new();
            if let Some(mut err) = sshd.stderr.take() {
                let _ = err.read_to_string(&mut stderr);
            }
            panic!("sshd exited prematurely ({status}): {stderr}");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for sshd on 127.0.0.1:{port}");
}

fn current_username() -> String {
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        return user;
    }
    let output = Command::new("id").arg("-un").output().expect("run id -un");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

struct SshdFixture {
    _root: TempDir,
    _sshd: EphemeralSshd,
    port: u16,
    user: String,
    client_key: std::path::PathBuf,
    known_hosts: std::path::PathBuf,
}

fn start_ephemeral_sshd() -> SshdFixture {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let data_dir = root.path().join("vaults");
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let host_key = root.path().join("ssh_host_ed25519_key");
    let client_key = root.path().join("client_ed25519");
    generate_ed25519_keypair(&host_key);
    generate_ed25519_keypair(&client_key);

    let client_pub = std::fs::read_to_string(root.path().join("client_ed25519.pub")).unwrap();
    let authorized_keys = root.path().join("authorized_keys");
    std::fs::write(&authorized_keys, format!("restrict {client_pub}")).unwrap();
    std::fs::set_permissions(&authorized_keys, std::fs::Permissions::from_mode(0o600)).unwrap();

    let port = pick_free_loopback_port();
    let host_pub = std::fs::read_to_string(root.path().join("ssh_host_ed25519_key.pub")).unwrap();
    let known_hosts = root.path().join("known_hosts");
    std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {host_pub}")).unwrap();

    let pid_file = root.path().join("sshd.pid");
    let sshd_config = root.path().join("sshd_config");
    let config_body = format!(
        "Port {port}\n\
         ListenAddress 127.0.0.1\n\
         HostKey {}\n\
         AuthorizedKeysFile {}\n\
         PidFile {}\n\
         UsePAM no\n\
         StrictModes no\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PubkeyAuthentication yes\n\
         AllowTcpForwarding no\n\
         AllowAgentForwarding no\n\
         PermitTunnel no\n\
         X11Forwarding no\n\
         PermitTTY no\n\
         ForceCommand '{BIN_PATH}' --data-dir '{}' --keep-backups 5 --heartbeat-secs 5\n",
        host_key.display(),
        authorized_keys.display(),
        pid_file.display(),
        data_dir.display(),
    );
    std::fs::write(&sshd_config, config_body).unwrap();

    let mut sshd_child = Command::new(SSHD_PATH)
        .arg("-D")
        .arg("-e")
        .arg("-f")
        .arg(&sshd_config)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ephemeral sshd");
    wait_for_sshd_port(port, &mut sshd_child);

    SshdFixture {
        _root: root,
        _sshd: EphemeralSshd { child: sshd_child },
        port,
        user: current_username(),
        client_key,
        known_hosts,
    }
}

fn handshake_v1(client: &mut SshSyncClient) {
    client.send_request(&ClientRequest::Hello {
        id: RequestId::new(1),
        v: PROTOCOL_VERSION,
    });
    assert!(matches!(
        client.recv_message(),
        ServerMessage::HelloOk { v: 1, .. }
    ));
}

#[test]
fn real_openssh_force_command_end_to_end() {
    if !Path::new(SSHD_PATH).is_file() {
        assert!(
            std::env::var("KEEPASSWM_REQUIRE_SSHD_TEST").is_err(),
            "KEEPASSWM_REQUIRE_SSHD_TEST is set, but {SSHD_PATH} is missing"
        );
        eprintln!("skipping real sshd test: {SSHD_PATH} not found");
        return;
    }

    let fixture = start_ephemeral_sshd();
    let vault = VaultName::parse("team.kdbx").unwrap();

    // Client A passes an attempted shell command (`id`) to prove ForceCommand ignores it completely.
    let mut client_a = SshSyncClient::connect(
        fixture.port,
        &fixture.user,
        &fixture.client_key,
        &fixture.known_hosts,
        Some("id"),
    );
    let mut client_b = SshSyncClient::connect(
        fixture.port,
        &fixture.user,
        &fixture.client_key,
        &fixture.known_hosts,
        None,
    );

    handshake_v1(&mut client_a);
    handshake_v1(&mut client_b);

    // Client A subscribes to team.kdbx.
    client_a.send_request(&ClientRequest::Subscribe {
        id: RequestId::new(2),
        vault: vault.clone(),
    });
    assert_eq!(
        client_a.recv_message(),
        ServerMessage::StatOk {
            id: RequestId::new(2),
            stat: VaultStat::Missing,
        }
    );

    // Client B uploads initial team.kdbx over SSH; Client A must receive Changed in < 500ms.
    let v1 = sample_kdbx(b"ssh-forcecommand-v1-encrypted-vault");
    let h1 = sha256_hash(&v1);
    let started = Instant::now();
    client_b.send_put(2, &vault, None, &v1);
    let ServerMessage::StatOk { stat: stat1, .. } = client_b.recv_message() else {
        panic!("expected StatOk from client B put");
    };
    assert_eq!(stat1.sha256(), Some(h1));

    let (tx, rx) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        let msg = client_a.recv_message();
        let _ = tx.send((client_a, msg));
    });
    let (mut client_a, pushed) = rx
        .recv_timeout(Duration::from_millis(500))
        .expect("SSH push event must arrive within 500ms");
    let ssh_push_latency = started.elapsed();
    reader.join().unwrap();

    assert_eq!(
        pushed,
        ServerMessage::Changed {
            vault: vault.clone(),
            stat: stat1,
        }
    );
    assert!(
        ssh_push_latency < Duration::from_millis(500),
        "SSH push latency {ssh_push_latency:?} exceeded 500ms"
    );
    eprintln!("measured real OpenSSH ForceCommand push latency: {ssh_push_latency:?}");

    // Client A downloads team.kdbx over SSH and verifies exact ciphertext bytes and SHA-256.
    client_a.send_request(&ClientRequest::Get {
        id: RequestId::new(3),
        vault: vault.clone(),
    });
    let ServerMessage::GetOk {
        sha256, body_bytes, ..
    } = client_a.recv_message()
    else {
        panic!("expected GetOk over SSH");
    };
    assert_eq!(sha256, h1);
    assert_eq!(client_a.recv_get_body(body_bytes), v1);

    // Client A updates vault; Client B stale put gets Conflict with current stat.
    let v2 = sample_kdbx(b"ssh-forcecommand-v2-updated");
    let h2 = sha256_hash(&v2);
    client_a.send_put(4, &vault, Some(h1), &v2);
    let ServerMessage::StatOk { stat: stat2, .. } = client_a.recv_message() else {
        panic!("expected StatOk on v2 put");
    };
    assert_eq!(stat2.sha256(), Some(h2));

    client_b.send_put(3, &vault, Some(h1), &sample_kdbx(b"stale-ssh-put"));
    let ServerMessage::Error { error, current, .. } = client_b.recv_message() else {
        panic!("expected Conflict over SSH");
    };
    assert_eq!(error, ErrorCode::Conflict);
    assert_eq!(current, Some(stat2));

    assert!(client_a.close_and_wait().success());
    assert!(client_b.close_and_wait().success());
}
