//! Multiplexed `kpwm-sync-v1` SSH `ForceCommand` session loop and locked frame writer.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keepasswm_core_sync_protocol::{
    ClientRequest, ErrorCode, MAX_HEADER_BYTES, PROTOCOL_VERSION, ProtocolError, RequestId,
    ServerMessage, VaultName, encode_server_message_line, parse_client_request_line,
};

use crate::storage::{GetSnapshot, PutOutcome, Storage, StorageError, read_retry_intr};
use crate::watcher::{SubscriptionMap, VaultSubscription, VaultWatcher, WatchControl};

/// Server implementation identifier advertised in `HelloOk.server_version`.
pub const SERVER_VERSION: &str = concat!("keepasswm-syncd/", env!("CARGO_PKG_VERSION"));

/// Maximum concurrent vault subscriptions allowed in a single session.
pub const MAX_SUBSCRIPTIONS_PER_SESSION: usize = 256;

/// Streaming copy buffer size when writing `get` binary payloads to stdout.
const STREAM_CHUNK_BYTES: usize = 65_536;

/// Synchronized stdout frame writer guaranteeing unbroken header + body framing.
struct FrameWriter<W: Write> {
    inner: Mutex<W>,
}

impl<W: Write> FrameWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            inner: Mutex::new(writer),
        }
    }

    fn send_message(&self, msg: &ServerMessage) -> io::Result<()> {
        let encoded = encode_server_message_line(msg).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to encode server message: {err}"),
            )
        })?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("stdout writer mutex poisoned"))?;
        guard.write_all(&encoded)?;
        guard.flush()
    }

    fn send_get_response(
        &self,
        header: &ServerMessage,
        snapshot: &mut GetSnapshot,
    ) -> io::Result<()> {
        let encoded = encode_server_message_line(header).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to encode get header: {err}"),
            )
        })?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("stdout writer mutex poisoned"))?;
        guard.write_all(&encoded)?;

        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut remaining = snapshot.body_bytes.get();
        while remaining > 0 {
            let max_chunk = u64::try_from(buf.len()).unwrap_or(65_536);
            let want = usize::try_from(remaining.min(max_chunk)).unwrap_or(1);
            let Some(slice) = buf.get_mut(..want) else {
                return Err(io::Error::other("invalid stream buffer slice"));
            };
            let n = read_retry_intr(&mut snapshot.file, slice)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vault file ended before declared body_bytes",
                ));
            }
            let Some(chunk) = slice.get(..n) else {
                return Err(io::Error::other("read exceeded buffer length"));
            };
            guard.write_all(chunk)?;
            let n_u64 = u64::try_from(n)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk length overflow"))?;
            remaining = remaining
                .checked_sub(n_u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "remaining underflow"))?;
        }
        guard.flush()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadLineOutcome {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

enum SessionFlow {
    Continue,
    Close,
}

/// Runs a full `kpwm-sync-v1` session over `input` and `output` until EOF, client disconnect,
/// or fatal framing/desync error.
///
/// Arms the Linux `inotify` watcher before processing the first request and joins the
/// watcher thread cleanly before returning.
///
/// # Errors
///
/// Returns an [`io::Error`] if initializing the watcher fails or an unexpected non-EOF /
/// non-`BrokenPipe` I/O error occurs.
pub fn run_session<R, W>(
    storage: &Arc<Storage>,
    heartbeat_interval: Duration,
    input: R,
    output: W,
) -> io::Result<()>
where
    R: Read,
    W: Write + Send + 'static,
{
    let subscriptions = Arc::new(Mutex::new(SubscriptionMap::new()));
    let writer = Arc::new(FrameWriter::new(output));

    let writer_changed = Arc::clone(&writer);
    let writer_heartbeat = Arc::clone(&writer);
    let watcher = VaultWatcher::spawn(
        Arc::clone(storage),
        Arc::clone(&subscriptions),
        heartbeat_interval,
        move |vault, stat| {
            writer_changed.send_message(&ServerMessage::Changed {
                vault: vault.clone(),
                stat,
            })
        },
        move || writer_heartbeat.send_message(&ServerMessage::Heartbeat),
    )?;
    let control = watcher.control();

    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, input);

    let loop_result = run_reader_loop(&mut reader, storage, &subscriptions, &writer, &control);
    drop(watcher);

    match loop_result {
        Ok(()) => Ok(()),
        Err(err) if is_disconnect_io_error(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

fn run_reader_loop<R: BufRead, W: Write>(
    reader: &mut R,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
    control: &WatchControl,
) -> io::Result<()> {
    loop {
        let line = match read_header_line(reader)? {
            ReadLineOutcome::Eof => return Ok(()),
            ReadLineOutcome::TooLarge => {
                let _ = send_error(
                    writer,
                    None,
                    ProtocolError::HeaderTooLarge.to_error_code(),
                    ProtocolError::HeaderTooLarge.to_string(),
                );
                return Ok(());
            }
            ReadLineOutcome::Line(line) => line,
        };

        let request = match parse_client_request_line(&line) {
            Ok(req) => req,
            Err(proto_err) => {
                // Close immediately to prevent stream desynchronization if this malformed line
                // was a `put` followed by unread raw binary vault bytes.
                let _ = send_error(
                    writer,
                    None,
                    proto_err.to_error_code(),
                    proto_err.to_string(),
                );
                return Ok(());
            }
        };

        match dispatch_request(request, reader, storage, subscriptions, writer, control)? {
            SessionFlow::Continue => {}
            SessionFlow::Close => return Ok(()),
        }
    }
}

fn dispatch_request<R: BufRead, W: Write>(
    request: ClientRequest,
    reader: &mut R,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
    control: &WatchControl,
) -> io::Result<SessionFlow> {
    match request {
        ClientRequest::Hello { id, v } => handle_hello(id, v, storage, writer),
        ClientRequest::Ping { id } => {
            writer.send_message(&ServerMessage::Pong { id })?;
            Ok(SessionFlow::Continue)
        }
        ClientRequest::Stat { id, vault } => handle_stat(id, &vault, storage, writer),
        ClientRequest::Get { id, vault } => handle_get(id, &vault, storage, writer),
        ClientRequest::Put {
            id,
            vault,
            expected_sha256,
            body_bytes,
        } => handle_put(
            id,
            &vault,
            expected_sha256,
            body_bytes,
            reader,
            storage,
            subscriptions,
            writer,
        ),
        ClientRequest::Subscribe { id, vault } => {
            handle_subscribe(id, &vault, storage, subscriptions, writer, control)
        }
        ClientRequest::Unsubscribe { id, vault } => {
            handle_unsubscribe(id, &vault, subscriptions, writer, control)
        }
    }
}

fn handle_hello<W: Write>(
    id: RequestId,
    v: u32,
    storage: &Storage,
    writer: &FrameWriter<W>,
) -> io::Result<SessionFlow> {
    if v != PROTOCOL_VERSION {
        send_error(
            writer,
            Some(id),
            ErrorCode::UnsupportedVersion,
            "unsupported protocol version".to_owned(),
        )?;
        return Ok(SessionFlow::Continue);
    }

    writer.send_message(&ServerMessage::HelloOk {
        id,
        v: PROTOCOL_VERSION,
        server_version: SERVER_VERSION.to_owned(),
        max_vault_bytes: storage.max_vault_bytes(),
        features: vec!["subscribe".to_owned()],
    })?;
    Ok(SessionFlow::Continue)
}

fn handle_stat<W: Write>(
    id: RequestId,
    vault: &VaultName,
    storage: &Storage,
    writer: &FrameWriter<W>,
) -> io::Result<SessionFlow> {
    match storage.stat_vault(vault) {
        Ok(stat) => writer.send_message(&ServerMessage::StatOk { id, stat })?,
        Err(_) => send_error(
            writer,
            Some(id),
            ErrorCode::InternalError,
            "failed to stat vault".to_owned(),
        )?,
    }
    Ok(SessionFlow::Continue)
}

fn handle_get<W: Write>(
    id: RequestId,
    vault: &VaultName,
    storage: &Storage,
    writer: &FrameWriter<W>,
) -> io::Result<SessionFlow> {
    match storage.open_for_get(vault) {
        Ok(mut snapshot) => {
            let header = ServerMessage::GetOk {
                id,
                sha256: snapshot.sha256,
                mtime: snapshot.mtime,
                body_bytes: snapshot.body_bytes,
            };
            writer.send_get_response(&header, &mut snapshot)?;
            Ok(SessionFlow::Continue)
        }
        Err(StorageError::NotFound) => {
            send_error(
                writer,
                Some(id),
                ErrorCode::NotFound,
                "vault does not exist".to_owned(),
            )?;
            Ok(SessionFlow::Continue)
        }
        Err(StorageError::TooLarge) => {
            send_error(
                writer,
                Some(id),
                ErrorCode::TooLarge,
                "vault exceeds maximum allowed size".to_owned(),
            )?;
            Ok(SessionFlow::Continue)
        }
        Err(StorageError::InvalidKdbx) => {
            send_error(
                writer,
                Some(id),
                ErrorCode::InvalidKdbx,
                "stored vault is not a valid KDBX file".to_owned(),
            )?;
            Ok(SessionFlow::Continue)
        }
        Err(
            StorageError::TruncatedBody
            | StorageError::StreamIo(_)
            | StorageError::SymlinkOrSpecialFile
            | StorageError::InsecurePermissions
            | StorageError::Io(_),
        ) => {
            send_error(
                writer,
                Some(id),
                ErrorCode::InternalError,
                "failed to read vault".to_owned(),
            )?;
            Ok(SessionFlow::Continue)
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "put dispatch passes parsed wire fields plus shared session handles directly"
)]
fn handle_put<R: BufRead, W: Write>(
    id: RequestId,
    vault: &VaultName,
    expected_sha256: Option<keepasswm_core_sync_protocol::VaultHash>,
    body_bytes: keepasswm_core_sync_protocol::BodyBytes,
    reader: &mut R,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
) -> io::Result<SessionFlow> {
    let put_res = storage.put_vault_with_hook(
        vault,
        expected_sha256,
        body_bytes,
        reader,
        |committed_stat| {
            // Lock order: flock (held by Storage) -> subscriptions.
            // Recording before flock release and bumping `generation` prevents this session's
            // own watcher thread from emitting a stale or self-echo `changed` event.
            if let Ok(mut guard) = subscriptions.lock()
                && let Some(sub) = guard.get_mut(vault)
            {
                sub.last_reported = Some(committed_stat);
                sub.generation = sub.generation.saturating_add(1);
            }
        },
    );

    match put_res {
        Ok(PutOutcome::Committed(stat) | PutOutcome::Unchanged(stat)) => {
            writer.send_message(&ServerMessage::StatOk { id, stat })?;
            Ok(SessionFlow::Continue)
        }
        Ok(PutOutcome::Conflict(current)) => {
            writer.send_message(&ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::Conflict,
                message: "vault hash mismatch".to_owned(),
                current: Some(current),
            })?;
            Ok(SessionFlow::Continue)
        }
        Err(err) => {
            let disconnect = err.requires_put_disconnect();
            let (code, msg) = match err {
                StorageError::TooLarge => (
                    ErrorCode::TooLarge,
                    "vault upload exceeds maximum allowed size",
                ),
                StorageError::InvalidKdbx => (ErrorCode::InvalidKdbx, "invalid KDBX header"),
                StorageError::TruncatedBody => (ErrorCode::BadRequest, "truncated upload body"),
                StorageError::NotFound
                | StorageError::StreamIo(_)
                | StorageError::SymlinkOrSpecialFile
                | StorageError::InsecurePermissions
                | StorageError::Io(_) => (ErrorCode::InternalError, "failed to store vault"),
            };
            let send_res = send_error(writer, Some(id), code, msg.to_owned());
            if disconnect {
                return Ok(SessionFlow::Close);
            }
            send_res?;
            Ok(SessionFlow::Continue)
        }
    }
}

fn handle_subscribe<W: Write>(
    id: RequestId,
    vault: &VaultName,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
    control: &WatchControl,
) -> io::Result<SessionFlow> {
    let previous = {
        let mut guard = subscriptions
            .lock()
            .map_err(|_| io::Error::other("subscriptions mutex poisoned"))?;
        if !guard.contains_key(vault) && guard.len() >= MAX_SUBSCRIPTIONS_PER_SESSION {
            drop(guard);
            send_error(
                writer,
                Some(id),
                ErrorCode::BadRequest,
                "maximum subscriptions per session reached".to_owned(),
            )?;
            return Ok(SessionFlow::Continue);
        }
        let prev = guard.get(vault).copied();
        let next_gen = prev.map_or(1, |s| s.generation.saturating_add(1));
        guard.insert(
            vault.clone(),
            VaultSubscription {
                last_reported: None,
                generation: next_gen,
                dirty: false,
            },
        );
        prev
    };

    let Ok(initial_stat) = storage.stat_vault(vault) else {
        if let Ok(mut guard) = subscriptions.lock()
            && guard
                .get(vault)
                .is_some_and(|sub| sub.last_reported.is_none())
        {
            if let Some(prev_sub) = previous {
                guard.insert(vault.clone(), prev_sub);
            } else {
                guard.remove(vault);
            }
        }
        send_error(
            writer,
            Some(id),
            ErrorCode::InternalError,
            "failed to stat vault".to_owned(),
        )?;
        return Ok(SessionFlow::Continue);
    };

    {
        // Lock order: subscriptions -> stdout (matches watcher thread).
        let mut guard = subscriptions
            .lock()
            .map_err(|_| io::Error::other("subscriptions mutex poisoned"))?;
        writer.send_message(&ServerMessage::StatOk {
            id,
            stat: initial_stat,
        })?;
        if let Some(sub) = guard.get_mut(vault) {
            sub.last_reported = Some(initial_stat);
            sub.generation = sub.generation.saturating_add(1);
        }
    }

    control.wake();
    Ok(SessionFlow::Continue)
}

fn handle_unsubscribe<W: Write>(
    id: RequestId,
    vault: &VaultName,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
    control: &WatchControl,
) -> io::Result<SessionFlow> {
    {
        // Lock order: subscriptions -> stdout (matches watcher thread).
        let mut guard = subscriptions
            .lock()
            .map_err(|_| io::Error::other("subscriptions mutex poisoned"))?;
        guard.remove(vault);
        writer.send_message(&ServerMessage::UnsubscribeOk { id })?;
    }
    control.wake();
    Ok(SessionFlow::Continue)
}

fn send_error<W: Write>(
    writer: &FrameWriter<W>,
    id: Option<RequestId>,
    error: ErrorCode,
    message: String,
) -> io::Result<()> {
    writer.send_message(&ServerMessage::Error {
        id,
        error,
        message,
        current: None,
    })
}

/// Reads a single `\n`-terminated header line strictly bounded to [`MAX_HEADER_BYTES`].
fn read_header_line<R: BufRead>(reader: &mut R) -> io::Result<ReadLineOutcome> {
    let mut line = Vec::with_capacity(256);

    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };

        if avail.is_empty() {
            if line.is_empty() {
                return Ok(ReadLineOutcome::Eof);
            }
            return Ok(ReadLineOutcome::Line(line));
        }

        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let take = nl_pos.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "line length overflow")
            })?;
            let new_len = line.len().checked_add(take).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "line length overflow")
            })?;
            if new_len > MAX_HEADER_BYTES {
                reader.consume(take);
                return Ok(ReadLineOutcome::TooLarge);
            }
            let Some(segment) = avail.get(..take) else {
                return Err(io::Error::other("buffer slice out of bounds"));
            };
            line.extend_from_slice(segment);
            reader.consume(take);
            return Ok(ReadLineOutcome::Line(line));
        }

        let chunk_len = avail.len();
        let new_len = line
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "line length overflow"))?;
        if new_len > MAX_HEADER_BYTES {
            reader.consume(chunk_len);
            return Ok(ReadLineOutcome::TooLarge);
        }
        line.extend_from_slice(avail);
        reader.consume(chunk_len);
    }
}

fn is_disconnect_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use keepasswm_core_sync_protocol::{
        BodyBytes, ClientRequest, ServerMessage, encode_client_request_line,
        parse_server_message_line,
    };
    use tempfile::TempDir;

    use super::*;

    struct SharedVec(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedVec {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ChunkedInterruptBufRead {
        interrupted_once: bool,
        fail_kind: Option<io::ErrorKind>,
        chunks: Vec<Vec<u8>>,
        index: usize,
        offset: usize,
    }

    impl Read for ChunkedInterruptBufRead {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl BufRead for ChunkedInterruptBufRead {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if let Some(kind) = self.fail_kind.take() {
                return Err(io::Error::new(kind, "simulated error"));
            }
            while self.index < self.chunks.len() {
                let chunk = &self.chunks[self.index];
                if self.offset < chunk.len() {
                    return Ok(&chunk[self.offset..]);
                }
                self.index = self.index.saturating_add(1);
                self.offset = 0;
            }
            Ok(&[])
        }

        fn consume(&mut self, amt: usize) {
            self.offset = self.offset.saturating_add(amt);
        }
    }

    fn sample_kdbx(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
        ];
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn hello_ping_stat_put_get_roundtrip() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());
        let vault = VaultName::parse("personal.kdbx").unwrap();
        let kdbx = sample_kdbx(b"encrypted-blob-1");

        let mut input = Vec::new();
        input.extend(
            encode_client_request_line(&ClientRequest::Hello {
                id: RequestId::new(1),
                v: PROTOCOL_VERSION,
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request_line(&ClientRequest::Ping {
                id: RequestId::new(2),
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request_line(&ClientRequest::Put {
                id: RequestId::new(3),
                vault: vault.clone(),
                expected_sha256: None,
                body_bytes: BodyBytes::new(u64::try_from(kdbx.len()).unwrap()).unwrap(),
            })
            .unwrap(),
        );
        input.extend(&kdbx);
        input.extend(
            encode_client_request_line(&ClientRequest::Get {
                id: RequestId::new(4),
                vault,
            })
            .unwrap(),
        );

        let output = Arc::new(Mutex::new(Vec::<u8>::new()));

        run_session(
            &storage,
            Duration::from_secs(30),
            Cursor::new(input),
            SharedVec(Arc::clone(&output)),
        )
        .unwrap();

        let bytes = output.lock().unwrap().clone();
        let mut cursor = BufReader::new(Cursor::new(bytes));

        let mut line = Vec::new();
        cursor.read_until(b'\n', &mut line).unwrap();
        assert!(matches!(
            parse_server_message_line(&line).unwrap(),
            ServerMessage::HelloOk { v: 1, .. }
        ));

        line.clear();
        cursor.read_until(b'\n', &mut line).unwrap();
        assert_eq!(
            parse_server_message_line(&line).unwrap(),
            ServerMessage::Pong {
                id: RequestId::new(2)
            }
        );

        line.clear();
        cursor.read_until(b'\n', &mut line).unwrap();
        let ServerMessage::StatOk { stat, .. } = parse_server_message_line(&line).unwrap() else {
            panic!("expected StatOk");
        };
        assert!(stat.exists());

        line.clear();
        cursor.read_until(b'\n', &mut line).unwrap();
        let ServerMessage::GetOk {
            sha256, body_bytes, ..
        } = parse_server_message_line(&line).unwrap()
        else {
            panic!("expected GetOk");
        };
        assert_eq!(Some(sha256), stat.sha256());
        let mut body = vec![0u8; usize::try_from(body_bytes.get()).unwrap()];
        cursor.read_exact(&mut body).unwrap();
        assert_eq!(body, kdbx);
    }

    #[test]
    fn closes_immediately_after_oversized_put_header_without_desync() {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(64).unwrap()).unwrap());
        let vault = VaultName::parse("personal.kdbx").unwrap();

        let mut input = Vec::new();
        // Put declaring 128 bytes (> server max 64) followed by a ping that MUST NOT be processed.
        input.extend(
            encode_client_request_line(&ClientRequest::Put {
                id: RequestId::new(10),
                vault,
                expected_sha256: None,
                body_bytes: BodyBytes::new(128).unwrap(),
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request_line(&ClientRequest::Ping {
                id: RequestId::new(11),
            })
            .unwrap(),
        );

        let output = Arc::new(Mutex::new(Vec::<u8>::new()));

        run_session(
            &storage,
            Duration::from_secs(30),
            Cursor::new(input),
            SharedVec(Arc::clone(&output)),
        )
        .unwrap();

        let bytes = output.lock().unwrap().clone();
        let msg = parse_server_message_line(&bytes).unwrap();
        assert!(matches!(
            msg,
            ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::TooLarge,
                current: None,
                ..
            } if id == RequestId::new(10)
        ));
    }

    #[test]
    fn read_header_line_exact_boundaries_and_eintr_handling() {
        // Exact MAX_HEADER_BYTES across two chunks (first without '\n', second ends at exact 16384).
        let chunk1 = vec![b'a'; 8_000];
        let mut chunk2 = vec![b'b'; MAX_HEADER_BYTES - 8_001];
        chunk2.push(b'\n');
        let mut reader = ChunkedInterruptBufRead {
            interrupted_once: false,
            fail_kind: None,
            chunks: vec![chunk1, chunk2],
            index: 0,
            offset: 0,
        };
        let ReadLineOutcome::Line(exact) = read_header_line(&mut reader).unwrap() else {
            panic!("exact MAX_HEADER_BYTES line must succeed");
        };
        assert_eq!(exact.len(), MAX_HEADER_BYTES);

        // One byte over MAX_HEADER_BYTES WITH newline -> TooLarge.
        let mut over_with_nl = vec![b'x'; MAX_HEADER_BYTES];
        over_with_nl.push(b'\n');
        assert_eq!(
            read_header_line(&mut BufReader::new(Cursor::new(over_with_nl))).unwrap(),
            ReadLineOutcome::TooLarge
        );

        // Multi-chunk line WITHOUT newline exceeding MAX_HEADER_BYTES by 1 byte -> TooLarge.
        let mut over_no_nl = ChunkedInterruptBufRead {
            interrupted_once: true,
            fail_kind: None,
            chunks: vec![vec![b'x'; MAX_HEADER_BYTES], vec![b'y']],
            index: 0,
            offset: 0,
        };
        assert_eq!(
            read_header_line(&mut over_no_nl).unwrap(),
            ReadLineOutcome::TooLarge
        );

        // Multi-chunk line WITHOUT newline equal to exact MAX_HEADER_BYTES returns Line (not TooLarge).
        let mut exact_no_nl = ChunkedInterruptBufRead {
            interrupted_once: true,
            fail_kind: None,
            chunks: vec![vec![b'x'; 8_000], vec![b'y'; MAX_HEADER_BYTES - 8_000]],
            index: 0,
            offset: 0,
        };
        let ReadLineOutcome::Line(no_nl) = read_header_line(&mut exact_no_nl).unwrap() else {
            panic!("exact MAX_HEADER_BYTES without newline should return Line for codec rejection");
        };
        assert_eq!(no_nl.len(), MAX_HEADER_BYTES);

        // Non-Interrupted I/O error propagates immediately.
        let mut failing = ChunkedInterruptBufRead {
            interrupted_once: true,
            fail_kind: Some(io::ErrorKind::PermissionDenied),
            chunks: Vec::new(),
            index: 0,
            offset: 0,
        };
        let err = read_header_line(&mut failing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn run_session_treats_broken_pipe_as_clean_disconnect_and_propagates_other_io_errors() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());
        let ping = encode_client_request_line(&ClientRequest::Ping {
            id: RequestId::new(1),
        })
        .unwrap();

        run_session(
            &storage,
            Duration::from_secs(30),
            Cursor::new(ping.clone()),
            FailingWriter(io::ErrorKind::BrokenPipe),
        )
        .unwrap();

        let err = run_session(
            &storage,
            Duration::from_secs(30),
            Cursor::new(ping),
            FailingWriter(io::ErrorKind::PermissionDenied),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn subscribe_enforces_cap_but_allows_resubscribing_existing_vault() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());

        let mut input = Vec::new();
        for i in 0..MAX_SUBSCRIPTIONS_PER_SESSION {
            let vault = VaultName::parse(&format!("v{i}.kdbx")).unwrap();
            input.extend(
                encode_client_request_line(&ClientRequest::Subscribe {
                    id: RequestId::new(u64::try_from(i + 1).unwrap()),
                    vault,
                })
                .unwrap(),
            );
        }
        // Re-subscribing to an existing vault at cap must SUCCEED.
        input.extend(
            encode_client_request_line(&ClientRequest::Subscribe {
                id: RequestId::new(10_000),
                vault: VaultName::parse("v0.kdbx").unwrap(),
            })
            .unwrap(),
        );
        // Subscribing to a brand-new 257th vault must FAIL with BadRequest.
        input.extend(
            encode_client_request_line(&ClientRequest::Subscribe {
                id: RequestId::new(10_001),
                vault: VaultName::parse("overflow.kdbx").unwrap(),
            })
            .unwrap(),
        );

        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        run_session(
            &storage,
            Duration::from_secs(30),
            Cursor::new(input),
            SharedVec(Arc::clone(&output)),
        )
        .unwrap();

        let bytes = output.lock().unwrap().clone();
        let mut cursor = BufReader::new(Cursor::new(bytes));
        let mut messages = Vec::new();
        loop {
            let mut line = Vec::new();
            if cursor.read_until(b'\n', &mut line).unwrap() == 0 {
                break;
            }
            messages.push(parse_server_message_line(&line).unwrap());
        }
        assert_eq!(messages.len(), MAX_SUBSCRIPTIONS_PER_SESSION + 2);
        assert!(matches!(
            messages[MAX_SUBSCRIPTIONS_PER_SESSION],
            ServerMessage::StatOk { id, .. } if id == RequestId::new(10_000)
        ));
        assert!(matches!(
            messages[MAX_SUBSCRIPTIONS_PER_SESSION + 1],
            ServerMessage::Error {
                id: Some(id),
                error: ErrorCode::BadRequest,
                ..
            } if id == RequestId::new(10_001)
        ));
    }
}
