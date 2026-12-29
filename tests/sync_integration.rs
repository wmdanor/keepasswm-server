//! End-to-end integration, concurrency, push-latency, backup-rotation, and security tests
//! against the compiled `keepasswm-server` binary.

use std::collections::BTreeSet;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use keepasswm_core_sync_protocol::{
    BodyBytes, ClientRequest, ErrorCode, FRAME_PREFIX_LEN, MAX_HEADER_BYTES, PROTOCOL_VERSION,
    RequestId, ServerMessage, VaultHash, VaultName, VaultStat, decode_frame_prefix,
    decode_server_message_payload, encode_client_request, encode_frame_prefix,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_keepasswm-server");

struct ServerClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl ServerClient {
    fn spawn(data_dir: &Path, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(BIN_PATH);
        cmd.arg("--data-dir")
            .arg(data_dir)
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn keepasswm-server");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(bytes).expect("write raw bytes");
        stdin.flush().expect("flush stdin");
    }

    fn send_request(&mut self, req: &ClientRequest) {
        let frame = encode_client_request(req).expect("encode request");
        self.send_raw(&frame);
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
        self.send_raw(&frame);
    }

    fn recv_message(&mut self) -> Option<ServerMessage> {
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        let mut filled = 0usize;
        while filled < FRAME_PREFIX_LEN {
            let n = self
                .stdout
                .read(&mut prefix[filled..])
                .expect("read server frame prefix");
            if n == 0 {
                assert_eq!(filled, 0, "truncated server frame prefix ({filled} bytes)");
                return None;
            }
            filled = filled.saturating_add(n);
        }
        let header_len = decode_frame_prefix(prefix).expect("valid server frame prefix");
        let mut payload = vec![0u8; header_len];
        self.stdout
            .read_exact(&mut payload)
            .expect("read server frame payload");
        Some(decode_server_message_payload(&payload).expect("decode server message"))
    }

    fn recv_get_body(&mut self, body_bytes: BodyBytes) -> Vec<u8> {
        let len = usize::try_from(body_bytes.get()).unwrap();
        let mut buf = vec![0u8; len];
        self.stdout.read_exact(&mut buf).expect("read get body");
        buf
    }

    fn close_and_wait(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait keepasswm-server")
    }
}

/// Crafts a raw Protobuf `ClientFrame { id, get: GetRequest { vault } }` bypassing `VaultName`
/// validation so integration tests can send adversarial vault paths directly on the wire.
fn raw_get_frame_with_unvalidated_vault(id: u8, vault: &str) -> Vec<u8> {
    let vault_len = u8::try_from(vault.len()).expect("short test vault name");
    let mut get_msg = Vec::with_capacity(vault.len().saturating_add(2));
    get_msg.push(0x0A); // GetRequest.vault (field 1, wire type 2)
    get_msg.push(vault_len);
    get_msg.extend_from_slice(vault.as_bytes());

    let get_len = u8::try_from(get_msg.len()).expect("short GetRequest");
    let mut payload = vec![0x08, id, 0x2A, get_len]; // id (field 1), get (field 5, wire type 2)
    payload.extend_from_slice(&get_msg);

    let prefix = encode_frame_prefix(payload.len()).expect("valid frame prefix");
    let mut frame = Vec::with_capacity(FRAME_PREFIX_LEN.saturating_add(payload.len()));
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&payload);
    frame
}

/// Crafts a raw Protobuf `ClientFrame { id, put: PutRequest { vault, body_bytes } }` bypassing
/// `VaultName` validation to verify immediate disconnect without stream desync.
fn raw_put_frame_with_unvalidated_vault(id: u8, vault: &str, body_bytes: u8) -> Vec<u8> {
    let vault_len = u8::try_from(vault.len()).expect("short test vault name");
    let mut put_msg = Vec::with_capacity(vault.len().saturating_add(4));
    put_msg.push(0x0A); // PutRequest.vault (field 1, wire type 2)
    put_msg.push(vault_len);
    put_msg.extend_from_slice(vault.as_bytes());
    put_msg.push(0x18); // PutRequest.body_bytes (field 3, wire type 0)
    put_msg.push(body_bytes);

    let put_len = u8::try_from(put_msg.len()).expect("short PutRequest");
    let mut payload = vec![0x08, id, 0x32, put_len]; // id (field 1), put (field 6, wire type 2)
    payload.extend_from_slice(&put_msg);

    let prefix = encode_frame_prefix(payload.len()).expect("valid frame prefix");
    let mut frame = Vec::with_capacity(FRAME_PREFIX_LEN.saturating_add(payload.len()));
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&payload);
    frame
}

impl Drop for ServerClient {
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

#[test]
fn hello_version_negotiation_and_ping() {
    let dir = TempDir::new().unwrap();
    let mut client = ServerClient::spawn(dir.path(), &[]);

    // Unsupported version fails gracefully while keeping session alive.
    client.send_request(&ClientRequest::Hello {
        id: RequestId::new(1),
        v: 99,
    });
    assert!(matches!(
        client.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::UnsupportedVersion,
            current: None,
            ..
        } if id == RequestId::new(1)
    ));

    // Supported v1 handshake succeeds.
    client.send_request(&ClientRequest::Hello {
        id: RequestId::new(2),
        v: PROTOCOL_VERSION,
    });
    assert!(matches!(
        client.recv_message().unwrap(),
        ServerMessage::HelloOk {
            id,
            v: 1,
            ref features,
            ..
        } if id == RequestId::new(2) && features.iter().any(|f| f == "subscribe")
    ));

    client.send_request(&ClientRequest::Ping {
        id: RequestId::new(3),
    });
    assert_eq!(
        client.recv_message().unwrap(),
        ServerMessage::Pong {
            id: RequestId::new(3)
        }
    );

    assert!(client.close_and_wait().success());
}

#[test]
fn crud_cas_and_conflict_flow() {
    let dir = TempDir::new().unwrap();
    let mut client = ServerClient::spawn(dir.path(), &["--keep-backups", "5"]);
    let vault = VaultName::parse("personal.kdbx").unwrap();

    // Missing vault stat & get.
    client.send_request(&ClientRequest::Stat {
        id: RequestId::new(4),
        vault: vault.clone(),
    });
    assert_eq!(
        client.recv_message().unwrap(),
        ServerMessage::StatOk {
            id: RequestId::new(4),
            stat: VaultStat::Missing
        }
    );

    client.send_request(&ClientRequest::Get {
        id: RequestId::new(5),
        vault: vault.clone(),
    });
    assert!(matches!(
        client.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::NotFound,
            current: None,
            ..
        } if id == RequestId::new(5)
    ));

    // Create initial vault with expected_sha256: None.
    let v1 = sample_kdbx(b"initial-encrypted-payload");
    let h1 = sha256_hash(&v1);
    client.send_put(6, &vault, None, &v1);
    let ServerMessage::StatOk { id, stat: stat1 } = client.recv_message().unwrap() else {
        panic!("expected StatOk");
    };
    assert_eq!(id, RequestId::new(6));
    assert_eq!(stat1.sha256(), Some(h1));
    assert_eq!(stat1.size(), u64::try_from(v1.len()).unwrap());

    // Get returns exact bytes and matching SHA-256.
    client.send_request(&ClientRequest::Get {
        id: RequestId::new(7),
        vault: vault.clone(),
    });
    let ServerMessage::GetOk {
        id,
        sha256,
        body_bytes,
        ..
    } = client.recv_message().unwrap()
    else {
        panic!("expected GetOk");
    };
    assert_eq!(id, RequestId::new(7));
    assert_eq!(sha256, h1);
    assert_eq!(client.recv_get_body(body_bytes), v1);

    // Update with matching SHA-256 succeeds.
    let v2 = sample_kdbx(b"updated-encrypted-payload-v2");
    let h2 = sha256_hash(&v2);
    client.send_put(8, &vault, Some(h1), &v2);
    let ServerMessage::StatOk { stat: stat2, .. } = client.recv_message().unwrap() else {
        panic!("expected StatOk");
    };
    assert_eq!(stat2.sha256(), Some(h2));

    // Stale CAS attempt fails with Conflict carrying exact current VaultStat and preserves v2.
    let stale = sample_kdbx(b"stale-writer-attempt");
    client.send_put(9, &vault, Some(h1), &stale);
    let ServerMessage::Error {
        id, error, current, ..
    } = client.recv_message().unwrap()
    else {
        panic!("expected conflict Error");
    };
    assert_eq!(id, Some(RequestId::new(9)));
    assert_eq!(error, ErrorCode::Conflict);
    assert_eq!(current, Some(stat2));

    // Disk contents remain untouched v2.
    assert_eq!(std::fs::read(dir.path().join("personal.kdbx")).unwrap(), v2);

    let status = client.close_and_wait();
    assert!(status.success(), "expected clean exit on EOF, got {status}");
}

#[test]
fn concurrent_eight_writers_cas_stress() {
    const WRITERS: usize = 8;
    const ROUNDS: usize = 5;

    let dir = TempDir::new().unwrap();
    let vault = VaultName::parse("race.kdbx").unwrap();

    // Seed initial version.
    let mut seeder = ServerClient::spawn(dir.path(), &["--keep-backups", "50"]);
    let v0 = sample_kdbx(b"round-0-seed");
    seeder.send_put(1, &vault, None, &v0);
    let ServerMessage::StatOk {
        stat: mut current, ..
    } = seeder.recv_message().unwrap()
    else {
        panic!("seed put failed");
    };
    assert!(seeder.close_and_wait().success());

    let mut expected_backup_hashes = BTreeSet::new();

    for round in 1..=ROUNDS {
        let prev_hash = current.sha256().expect("vault exists");
        let barrier = Arc::new(Barrier::new(WRITERS));
        let mut handles = Vec::with_capacity(WRITERS);

        for writer_idx in 0..WRITERS {
            let dir_path = dir.path().to_path_buf();
            let vault_clone = vault.clone();
            let barrier_clone = Arc::clone(&barrier);

            handles.push(thread::spawn(move || {
                let mut client = ServerClient::spawn(&dir_path, &["--keep-backups", "50"]);
                // Handshake first so the process is fully initialized before the race barrier.
                client.send_request(&ClientRequest::Hello {
                    id: RequestId::new(1),
                    v: PROTOCOL_VERSION,
                });
                let _ = client.recv_message().unwrap();

                let payload = sample_kdbx(format!("round-{round}-writer-{writer_idx}").as_bytes());
                let payload_hash = sha256_hash(&payload);

                barrier_clone.wait();
                client.send_put(2, &vault_clone, Some(prev_hash), &payload);
                let resp = client.recv_message().unwrap();
                let status = client.close_and_wait();
                assert!(status.success(), "writer {writer_idx} exited with {status}");
                (payload, payload_hash, resp)
            }));
        }

        let mut winners = Vec::new();
        let mut conflicts = Vec::new();

        for handle in handles {
            let (payload, payload_hash, resp) = handle.join().unwrap();
            match resp {
                ServerMessage::StatOk { stat, .. } => {
                    assert_eq!(stat.sha256(), Some(payload_hash));
                    winners.push((payload, stat));
                }
                ServerMessage::Error {
                    error: ErrorCode::Conflict,
                    current: Some(conflict_stat),
                    ..
                } => {
                    conflicts.push(conflict_stat);
                }
                other @ (ServerMessage::HelloOk { .. }
                | ServerMessage::Pong { .. }
                | ServerMessage::UnsubscribeOk { .. }
                | ServerMessage::GetOk { .. }
                | ServerMessage::Error { .. }
                | ServerMessage::Changed { .. }
                | ServerMessage::Heartbeat) => {
                    panic!("unexpected concurrent put response: {other:?}")
                }
            }
        }

        assert_eq!(winners.len(), 1, "round {round}: exactly 1 writer must win");
        assert_eq!(
            conflicts.len(),
            WRITERS - 1,
            "round {round}: remaining 7 writers must receive conflict"
        );

        let (winning_bytes, winning_stat) = winners.remove(0);
        for conflict_stat in conflicts {
            assert_eq!(conflict_stat, winning_stat);
        }

        // Disk file matches winner cleanly without corruption.
        let disk_bytes = std::fs::read(dir.path().join("race.kdbx")).unwrap();
        assert_eq!(disk_bytes, winning_bytes);

        expected_backup_hashes.insert(prev_hash);
        current = winning_stat;
    }

    // Zero leftover temp files.
    let tmp_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
        .collect();
    assert!(tmp_files.is_empty(), "leftover temp files: {tmp_files:?}");

    // Backups match every superseded version exactly.
    let mut actual_backup_hashes = BTreeSet::new();
    for entry in std::fs::read_dir(dir.path().join(".backups").join("race.kdbx.d")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        actual_backup_hashes.insert(sha256_hash(&bytes));
    }
    assert_eq!(actual_backup_hashes, expected_backup_hashes);
}

#[test]
fn subsecond_cross_process_push_and_unsubscribe() {
    let dir = TempDir::new().unwrap();
    let vault = VaultName::parse("shared.kdbx").unwrap();

    let mut sub_client = ServerClient::spawn(dir.path(), &["--heartbeat-secs", "2"]);
    let mut pub_client = ServerClient::spawn(dir.path(), &["--heartbeat-secs", "2"]);

    // Subscriber subscribes before vault exists.
    sub_client.send_request(&ClientRequest::Subscribe {
        id: RequestId::new(1),
        vault: vault.clone(),
    });
    assert_eq!(
        sub_client.recv_message().unwrap(),
        ServerMessage::StatOk {
            id: RequestId::new(1),
            stat: VaultStat::Missing
        }
    );

    // Publisher creates vault; measure push latency on subscriber.
    let v1 = sample_kdbx(b"cross-process-push-v1");
    let h1 = sha256_hash(&v1);
    let started = Instant::now();
    pub_client.send_put(10, &vault, None, &v1);
    let ServerMessage::StatOk {
        stat: pub_stat1, ..
    } = pub_client.recv_message().unwrap()
    else {
        panic!("publisher put failed");
    };

    let (tx, rx) = std::sync::mpsc::channel();
    let reader_handle = thread::spawn(move || {
        let msg = sub_client.recv_message();
        let _ = tx.send((sub_client, msg));
    });

    let (mut sub_client, pushed) = rx
        .recv_timeout(Duration::from_millis(500))
        .expect("changed push must arrive within 500ms");
    let push_latency = started.elapsed();
    reader_handle.join().unwrap();

    assert_eq!(
        pushed,
        Some(ServerMessage::Changed {
            vault: vault.clone(),
            stat: pub_stat1
        })
    );
    assert_eq!(pub_stat1.sha256(), Some(h1));
    assert!(
        push_latency < Duration::from_millis(500),
        "push latency {push_latency:?} exceeded 500ms"
    );
    eprintln!("measured cross-process inotify push latency: {push_latency:?}");

    // Subscriber self-put should NOT emit a redundant self-echo Changed event.
    let v2 = sample_kdbx(b"self-put-v2");
    sub_client.send_put(2, &vault, Some(h1), &v2);
    let ServerMessage::StatOk { stat: stat2, .. } = sub_client.recv_message().unwrap() else {
        panic!("self put failed");
    };
    // Give the watcher thread time to process the inotify event and confirm no self-echo arrives.
    thread::sleep(Duration::from_millis(50));
    sub_client.send_request(&ClientRequest::Ping {
        id: RequestId::new(20),
    });
    assert_eq!(
        sub_client.recv_message().unwrap(),
        ServerMessage::Pong {
            id: RequestId::new(20)
        }
    );
    sub_client.send_request(&ClientRequest::Unsubscribe {
        id: RequestId::new(3),
        vault: vault.clone(),
    });
    assert_eq!(
        sub_client.recv_message().unwrap(),
        ServerMessage::UnsubscribeOk {
            id: RequestId::new(3)
        }
    );

    // Subsequent update from publisher must NOT trigger Changed after unsubscribe.
    let v3 = sample_kdbx(b"after-unsubscribe-v3");
    pub_client.send_put(11, &vault, stat2.sha256(), &v3);
    let ServerMessage::StatOk { .. } = pub_client.recv_message().unwrap() else {
        panic!("v3 put failed");
    };
    sub_client.send_request(&ClientRequest::Ping {
        id: RequestId::new(4),
    });
    assert_eq!(
        sub_client.recv_message().unwrap(),
        ServerMessage::Pong {
            id: RequestId::new(4)
        }
    );

    assert!(pub_client.close_and_wait().success());
    assert!(sub_client.close_and_wait().success());
}

#[test]
fn heartbeat_emitted_on_subscribed_session() {
    let dir = TempDir::new().unwrap();
    let vault = VaultName::parse("hb.kdbx").unwrap();

    let mut client = ServerClient::spawn(dir.path(), &["--heartbeat-secs", "1"]);
    client.send_request(&ClientRequest::Subscribe {
        id: RequestId::new(1),
        vault,
    });
    assert_eq!(
        client.recv_message().unwrap(),
        ServerMessage::StatOk {
            id: RequestId::new(1),
            stat: VaultStat::Missing
        }
    );

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let msg = client.recv_message();
        let _ = tx.send((client, msg));
    });
    let (client, msg) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("heartbeat must arrive within 3s");
    handle.join().unwrap();
    assert_eq!(msg, Some(ServerMessage::Heartbeat));
    assert!(client.close_and_wait().success());
}

#[test]
fn immutable_backup_rotation_and_path_isolation() {
    let dir = TempDir::new().unwrap();
    let vault = VaultName::parse("vault.kdbx").unwrap();

    let mut client = ServerClient::spawn(dir.path(), &["--keep-backups", "4"]);
    let mut prev_hash = None;
    let mut version_hashes = Vec::new();

    for i in 1..=7u8 {
        let bytes = sample_kdbx(format!("vault-version-{i}").as_bytes());
        let hash = sha256_hash(&bytes);
        client.send_put(u64::from(i), &vault, prev_hash, &bytes);
        let ServerMessage::StatOk { stat, .. } = client.recv_message().unwrap() else {
            panic!("put v{i} failed");
        };
        assert_eq!(stat.sha256(), Some(hash));
        prev_hash = Some(hash);
        version_hashes.push(hash);
    }
    assert!(client.close_and_wait().success());

    // Exactly 4 backups retained: v3, v4, v5, v6 (v1, v2 pruned; v7 is active).
    let backup_dir = dir.path().join(".backups").join("vault.kdbx.d");
    let backup_dir_mode = std::fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(backup_dir_mode, 0o700);

    let mut backup_hashes = BTreeSet::new();
    let mut count = 0usize;
    for entry in std::fs::read_dir(&backup_dir).unwrap() {
        let path = entry.unwrap().path();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let bytes = std::fs::read(&path).unwrap();
        backup_hashes.insert(sha256_hash(&bytes));
        count += 1;
    }
    assert_eq!(count, 4);
    let expected: BTreeSet<_> = version_hashes[2..6].iter().copied().collect();
    assert_eq!(backup_hashes, expected);

    // Protocol rejects attempts to reach .backups/, parent dirs, or lock file.
    for bad_name in [
        ".backups/vault.kdbx",
        ".backups/vault.kdbx.d",
        "../vault.kdbx",
        ".keepasswm-server.lock",
        "sub/vault.kdbx",
        "vault..kdbx",
    ] {
        let mut c = ServerClient::spawn(dir.path(), &[]);
        c.send_raw(&raw_get_frame_with_unvalidated_vault(1, bad_name));
        let resp = c.recv_message().unwrap();
        assert!(
            matches!(
                resp,
                ServerMessage::Error {
                    id: None,
                    error: ErrorCode::InvalidVaultName,
                    current: None,
                    ..
                }
            ),
            "bad vault name {bad_name} yielded unexpected response: {resp:?}"
        );
        // Server closes stream after unparseable request header.
        assert_eq!(c.recv_message(), None);
        assert!(c.close_and_wait().success());
    }
}

#[test]
fn rejects_invalid_kdbx_oversized_truncated_and_huge_headers() {
    let dir = TempDir::new().unwrap();
    let vault = VaultName::parse("safe.kdbx").unwrap();

    // Seed valid vault.
    let v1 = sample_kdbx(b"known-good-v1");
    let h1 = sha256_hash(&v1);
    let mut c = ServerClient::spawn(dir.path(), &["--max-vault-bytes", "128"]);
    c.send_put(1, &vault, None, &v1);
    assert!(matches!(
        c.recv_message().unwrap(),
        ServerMessage::StatOk { .. }
    ));

    // Invalid KDBX magic is rejected AFTER draining body; session stays synchronized!
    let garbage = b"this-is-not-a-kdbx-header-payload";
    c.send_put(2, &vault, Some(h1), garbage);
    assert!(matches!(
        c.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::InvalidKdbx,
            current: None,
            ..
        } if id == RequestId::new(2)
    ));
    c.send_request(&ClientRequest::Ping {
        id: RequestId::new(3),
    });
    assert_eq!(
        c.recv_message().unwrap(),
        ServerMessage::Pong {
            id: RequestId::new(3)
        }
    );

    // Oversized put (> 128 bytes) returns TooLarge and immediately closes session.
    let big = sample_kdbx(&[0xBB; 200]);
    c.send_put(4, &vault, Some(h1), &big);
    assert!(matches!(
        c.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::TooLarge,
            current: None,
            ..
        } if id == RequestId::new(4)
    ));
    assert_eq!(c.recv_message(), None);
    assert!(c.close_and_wait().success());

    // Truncated put body closes cleanly and leaves existing vault & temp dir clean.
    let mut c_trunc = ServerClient::spawn(dir.path(), &[]);
    let header = encode_client_request(&ClientRequest::Put {
        id: RequestId::new(5),
        vault,
        expected_sha256: Some(h1),
        body_bytes: BodyBytes::new(100).unwrap(),
    })
    .unwrap();
    c_trunc.send_raw(&header);
    c_trunc.send_raw(&sample_kdbx(b"only-20-bytes"));
    drop(c_trunc.stdin.take());
    let trunc_resp = c_trunc.recv_message().unwrap();
    assert!(matches!(
        trunc_resp,
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::BadRequest,
            current: None,
            ..
        } if id == RequestId::new(5)
    ));
    assert!(c_trunc.close_and_wait().success());
    assert_eq!(std::fs::read(dir.path().join("safe.kdbx")).unwrap(), v1);

    // Zero leftover temp files.
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn rejects_malformed_binary_framing_and_oversized_headers() {
    let dir = TempDir::new().unwrap();

    // Zero length, > MAX_HEADER_BYTES, u32::MAX, truncated prefix, truncated payload,
    // and invalid Protobuf all return BadRequest and close immediately without OOM.
    let over_max = u32::try_from(MAX_HEADER_BYTES)
        .unwrap()
        .saturating_add(1)
        .to_be_bytes()
        .to_vec();
    let max_u32 = u32::MAX.to_be_bytes().to_vec();
    let truncated_payload = [0x00, 0x00, 0x00, 0x10, 0x08, 0x01].to_vec();
    let invalid_protobuf = [0x00, 0x00, 0x00, 0x02, 0xFF, 0xFF].to_vec();
    for bad_frame in [
        vec![0x00, 0x00, 0x00, 0x00],
        over_max,
        max_u32,
        vec![0x00, 0x00],
        truncated_payload,
        invalid_protobuf,
    ] {
        let mut c_bad = ServerClient::spawn(dir.path(), &[]);
        let _ = c_bad.stdin.as_mut().unwrap().write_all(&bad_frame);
        let _ = c_bad.stdin.as_mut().unwrap().flush();
        drop(c_bad.stdin.take());
        assert!(matches!(
            c_bad.recv_message().unwrap(),
            ServerMessage::Error {
                id: None,
                error: ErrorCode::BadRequest,
                current: None,
                ..
            }
        ));
        assert_eq!(c_bad.recv_message(), None);
        assert!(c_bad.close_and_wait().success());
    }
}

#[test]
fn rejects_symlinks_and_unsafe_startup_directories() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();

    let outside_file = outside.path().join("target.kdbx");
    let outside_bytes = sample_kdbx(b"do-not-read-or-overwrite");
    std::fs::write(&outside_file, &outside_bytes).unwrap();
    symlink(&outside_file, dir.path().join("evil.kdbx")).unwrap();
    let evil = VaultName::parse("evil.kdbx").unwrap();

    let mut c_sym = ServerClient::spawn(dir.path(), &[]);
    c_sym.send_request(&ClientRequest::Stat {
        id: RequestId::new(20),
        vault: evil.clone(),
    });
    assert!(matches!(
        c_sym.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::InternalError,
            ..
        } if id == RequestId::new(20)
    ));

    c_sym.send_request(&ClientRequest::Get {
        id: RequestId::new(21),
        vault: evil.clone(),
    });
    assert!(matches!(
        c_sym.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::InternalError,
            ..
        } if id == RequestId::new(21)
    ));

    let attempt = sample_kdbx(b"overwrite-attempt");
    c_sym.send_put(22, &evil, None, &attempt);
    assert!(matches!(
        c_sym.recv_message().unwrap(),
        ServerMessage::Error {
            id: Some(id),
            error: ErrorCode::InternalError,
            ..
        } if id == RequestId::new(22)
    ));
    assert!(c_sym.close_and_wait().success());
    assert_eq!(std::fs::read(&outside_file).unwrap(), outside_bytes);

    // Startup rejects non-existent data dir, symlinked .backups/, and symlinked lock file.
    let missing_status = Command::new(BIN_PATH)
        .arg("--data-dir")
        .arg(dir.path().join("does-not-exist"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!missing_status.success());

    let bad_backups_dir = TempDir::new().unwrap();
    symlink(outside.path(), bad_backups_dir.path().join(".backups")).unwrap();
    let sym_backups_status = Command::new(BIN_PATH)
        .arg("--data-dir")
        .arg(bad_backups_dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!sym_backups_status.success());

    let bad_lock_dir = TempDir::new().unwrap();
    symlink(
        &outside_file,
        bad_lock_dir.path().join(".keepasswm-server.lock"),
    )
    .unwrap();
    let sym_lock_status = Command::new(BIN_PATH)
        .arg("--data-dir")
        .arg(bad_lock_dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!sym_lock_status.success());

    // Group-writable or world-writable data_dir refused at startup.
    let world_dir = TempDir::new().unwrap();
    std::fs::set_permissions(world_dir.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
    let insecure_dir_status = Command::new(BIN_PATH)
        .arg("--data-dir")
        .arg(world_dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!insecure_dir_status.success());
}

#[test]
fn rejects_fifo_and_directory_at_vault_path_without_blocking() {
    let dir = TempDir::new().unwrap();
    let fifo_path = dir.path().join("pipe.kdbx");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo_path,
        rustix::fs::Mode::RUSR.union(rustix::fs::Mode::WUSR),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("folder.kdbx")).unwrap();

    let mut client = ServerClient::spawn(dir.path(), &[]);
    for (idx, raw_name) in ["pipe.kdbx", "folder.kdbx"].into_iter().enumerate() {
        let vault = VaultName::parse(raw_name).unwrap();
        let base_id = u64::try_from(idx * 10 + 1).unwrap();

        client.send_request(&ClientRequest::Stat {
            id: RequestId::new(base_id),
            vault: vault.clone(),
        });
        assert!(matches!(
            client.recv_message().unwrap(),
            ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::InternalError,
                ..
            } if id == RequestId::new(base_id)
        ));

        client.send_request(&ClientRequest::Get {
            id: RequestId::new(base_id + 1),
            vault: vault.clone(),
        });
        assert!(matches!(
            client.recv_message().unwrap(),
            ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::InternalError,
                ..
            } if id == RequestId::new(base_id + 1)
        ));

        client.send_put(base_id + 2, &vault, None, &sample_kdbx(b"payload"));
        assert!(matches!(
            client.recv_message().unwrap(),
            ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::InternalError,
                ..
            } if id == RequestId::new(base_id + 2)
        ));
    }

    assert!(client.close_and_wait().success());
}

#[test]
fn invalid_vault_name_on_put_disconnects_immediately() {
    let dir = TempDir::new().unwrap();
    let mut client = ServerClient::spawn(dir.path(), &[]);

    let mut payload = raw_put_frame_with_unvalidated_vault(1, "../escape.kdbx", 20);
    payload.extend_from_slice(&sample_kdbx(b"12345678"));
    payload.extend_from_slice(
        &encode_client_request(&ClientRequest::Ping {
            id: RequestId::new(2),
        })
        .unwrap(),
    );
    client.send_raw(&payload);

    assert!(matches!(
        client.recv_message().unwrap(),
        ServerMessage::Error {
            id: None,
            error: ErrorCode::InvalidVaultName,
            current: None,
            ..
        }
    ));
    // Must close immediately without attempting to parse trailing binary body or ping.
    assert_eq!(client.recv_message(), None);
    assert!(client.close_and_wait().success());
}

#[test]
fn multichunk_get_with_newlines_and_concurrent_push_stays_framed() {
    let dir = TempDir::new().unwrap();
    let big_vault = VaultName::parse("big.kdbx").unwrap();
    let other_vault = VaultName::parse("other.kdbx").unwrap();

    // 200 KiB payload filled with alternating 0x0A newlines to exercise raw binary stdout.
    let mut body_data = Vec::with_capacity(200_000);
    for i in 0..200_000usize {
        body_data.push(if i % 2 == 0 {
            b'\n'
        } else {
            u8::try_from(i % 251).unwrap()
        });
    }
    let big_bytes = sample_kdbx(&body_data);
    let big_hash = sha256_hash(&big_bytes);

    let mut client_a = ServerClient::spawn(dir.path(), &["--heartbeat-secs", "1"]);
    client_a.send_put(1, &big_vault, None, &big_bytes);
    assert!(matches!(
        client_a.recv_message().unwrap(),
        ServerMessage::StatOk { .. }
    ));
    client_a.send_request(&ClientRequest::Subscribe {
        id: RequestId::new(2),
        vault: other_vault.clone(),
    });
    assert_eq!(
        client_a.recv_message().unwrap(),
        ServerMessage::StatOk {
            id: RequestId::new(2),
            stat: VaultStat::Missing
        }
    );

    // Concurrent publisher rapidly updates `other.kdbx` while client_a streams 200 KiB `big.kdbx`.
    let dir_clone = dir.path().to_path_buf();
    let other_clone = other_vault.clone();
    let writer_thread = thread::spawn(move || {
        let mut pub_client = ServerClient::spawn(&dir_clone, &[]);
        let mut prev = None;
        for i in 0..5u8 {
            let bytes = sample_kdbx(&[b'u', i]);
            pub_client.send_put(u64::from(i + 1), &other_clone, prev, &bytes);
            let ServerMessage::StatOk { stat, .. } = pub_client.recv_message().unwrap() else {
                panic!("publisher update failed");
            };
            prev = stat.sha256();
        }
        assert!(pub_client.close_and_wait().success());
    });

    for round in 0..4u64 {
        let req_id = RequestId::new(100 + round);
        client_a.send_request(&ClientRequest::Get {
            id: req_id,
            vault: big_vault.clone(),
        });
        loop {
            match client_a.recv_message().unwrap() {
                ServerMessage::GetOk {
                    id,
                    sha256,
                    body_bytes,
                    ..
                } => {
                    assert_eq!(id, req_id);
                    assert_eq!(sha256, big_hash);
                    let downloaded = client_a.recv_get_body(body_bytes);
                    assert_eq!(downloaded, big_bytes);
                    break;
                }
                ServerMessage::Changed { vault, .. } => {
                    assert_eq!(vault, other_vault);
                }
                ServerMessage::Heartbeat => {}
                other @ (ServerMessage::HelloOk { .. }
                | ServerMessage::Pong { .. }
                | ServerMessage::StatOk { .. }
                | ServerMessage::UnsubscribeOk { .. }
                | ServerMessage::Error { .. }) => {
                    panic!("unexpected message during interleaved get: {other:?}")
                }
            }
        }
    }

    writer_thread.join().unwrap();
    assert!(client_a.close_and_wait().success());
}
