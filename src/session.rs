//! Multiplexed `kpwm-sync-v1` SSH `ForceCommand` session loop and locked frame writer.

use std::io::{self, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keepasswm_core_sync_protocol::{
    ClientRequest, ErrorCode, FRAME_PREFIX_LEN, PROTOCOL_VERSION, ProtocolError, RequestId,
    ServerMessage, VaultName, decode_client_request_payload, decode_frame_prefix,
    encode_server_message,
};

use crate::storage::{GetSnapshot, PutOutcome, Storage, StorageError, read_retry_intr};
use crate::watcher::{SubscriptionMap, VaultSubscription, VaultWatcher, WatchControl};

/// Server implementation identifier advertised in `HelloOk.server_version`.
pub const SERVER_VERSION: &str = concat!("keepasswm-server/", env!("CARGO_PKG_VERSION"));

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
        let encoded = encode_server_message(msg).map_err(|err| {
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
        let encoded = encode_server_message(header).map_err(|err| {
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
enum ReadFrameOutcome {
    Eof,
    Protocol(ProtocolError),
    Payload(Vec<u8>),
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

fn run_reader_loop<R: Read, W: Write>(
    reader: &mut R,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    writer: &FrameWriter<W>,
    control: &WatchControl,
) -> io::Result<()> {
    loop {
        let payload = match read_header_frame(reader)? {
            ReadFrameOutcome::Eof => return Ok(()),
            ReadFrameOutcome::Protocol(proto_err) => {
                let _ = send_error(
                    writer,
                    None,
                    proto_err.to_error_code(),
                    proto_err.to_string(),
                );
                return Ok(());
            }
            ReadFrameOutcome::Payload(payload) => payload,
        };

        let request = match decode_client_request_payload(&payload) {
            Ok(req) => req,
            Err(proto_err) => {
                // Close immediately to prevent stream desynchronization if this malformed frame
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

fn dispatch_request<R: Read, W: Write>(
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
fn handle_put<R: Read, W: Write>(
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

enum ReadExactOutcome {
    Complete,
    CleanEof,
    Truncated,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<ReadExactOutcome> {
    let mut filled: usize = 0;
    while filled < buf.len() {
        let Some(slice) = buf.get_mut(filled..) else {
            return Err(io::Error::other("invalid read buffer slice"));
        };
        match read_retry_intr(reader, slice)? {
            0 => {
                return if filled == 0 {
                    Ok(ReadExactOutcome::CleanEof)
                } else {
                    Ok(ReadExactOutcome::Truncated)
                };
            }
            n => filled = filled.saturating_add(n),
        }
    }
    Ok(ReadExactOutcome::Complete)
}

/// Reads a single length-prefixed Protobuf header frame (`[4-byte BE len][payload]`),
/// validating `1..=MAX_HEADER_BYTES` before allocating the payload buffer.
fn read_header_frame<R: Read>(reader: &mut R) -> io::Result<ReadFrameOutcome> {
    let mut prefix = [0u8; FRAME_PREFIX_LEN];
    match read_exact_or_eof(reader, &mut prefix)? {
        ReadExactOutcome::CleanEof => return Ok(ReadFrameOutcome::Eof),
        ReadExactOutcome::Truncated => {
            return Ok(ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming));
        }
        ReadExactOutcome::Complete => {}
    }

    let header_len = match decode_frame_prefix(prefix) {
        Ok(len) => len,
        Err(proto_err) => return Ok(ReadFrameOutcome::Protocol(proto_err)),
    };

    let mut payload = vec![0u8; header_len];
    match read_exact_or_eof(reader, &mut payload)? {
        ReadExactOutcome::Complete => Ok(ReadFrameOutcome::Payload(payload)),
        ReadExactOutcome::CleanEof | ReadExactOutcome::Truncated => {
            Ok(ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming))
        }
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
        BodyBytes, ClientRequest, MAX_HEADER_BYTES, ServerMessage, decode_server_message,
        decode_server_message_payload, encode_client_request, encode_frame_prefix,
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

    struct ChunkedInterruptRead {
        interrupted_once: bool,
        fail_after_chunks: Option<io::ErrorKind>,
        chunks: Vec<Vec<u8>>,
        index: usize,
        offset: usize,
    }

    impl Read for ChunkedInterruptRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            while self.index < self.chunks.len() {
                let chunk = &self.chunks[self.index];
                if self.offset < chunk.len() {
                    let remaining = &chunk[self.offset..];
                    let take = remaining.len().min(buf.len());
                    buf[..take].copy_from_slice(&remaining[..take]);
                    self.offset = self.offset.saturating_add(take);
                    return Ok(take);
                }
                self.index = self.index.saturating_add(1);
                self.offset = 0;
            }
            if let Some(kind) = self.fail_after_chunks.take() {
                return Err(io::Error::new(kind, "simulated error"));
            }
            Ok(0)
        }
    }

    fn read_server_frame<R: Read>(reader: &mut R) -> Option<ServerMessage> {
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        match read_exact_or_eof(reader, &mut prefix).unwrap() {
            ReadExactOutcome::CleanEof => return None,
            ReadExactOutcome::Truncated => panic!("truncated server frame prefix"),
            ReadExactOutcome::Complete => {}
        }
        let len = decode_frame_prefix(prefix).unwrap();
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).unwrap();
        Some(decode_server_message_payload(&payload).unwrap())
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
            encode_client_request(&ClientRequest::Hello {
                id: RequestId::new(1),
                v: PROTOCOL_VERSION,
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request(&ClientRequest::Ping {
                id: RequestId::new(2),
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request(&ClientRequest::Put {
                id: RequestId::new(3),
                vault: vault.clone(),
                expected_sha256: None,
                body_bytes: BodyBytes::new(u64::try_from(kdbx.len()).unwrap()).unwrap(),
            })
            .unwrap(),
        );
        input.extend(&kdbx);
        input.extend(
            encode_client_request(&ClientRequest::Get {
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
        let mut cursor = Cursor::new(bytes);

        assert!(matches!(
            read_server_frame(&mut cursor).unwrap(),
            ServerMessage::HelloOk { v: 1, .. }
        ));

        assert_eq!(
            read_server_frame(&mut cursor).unwrap(),
            ServerMessage::Pong {
                id: RequestId::new(2)
            }
        );

        let ServerMessage::StatOk { stat, .. } = read_server_frame(&mut cursor).unwrap() else {
            panic!("expected StatOk");
        };
        assert!(stat.exists());

        let ServerMessage::GetOk {
            sha256, body_bytes, ..
        } = read_server_frame(&mut cursor).unwrap()
        else {
            panic!("expected GetOk");
        };
        assert_eq!(Some(sha256), stat.sha256());
        let mut body = vec![0u8; usize::try_from(body_bytes.get()).unwrap()];
        cursor.read_exact(&mut body).unwrap();
        assert_eq!(body, kdbx);
        assert_eq!(read_server_frame(&mut cursor), None);
    }

    #[test]
    fn closes_immediately_after_oversized_put_header_without_desync() {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(64).unwrap()).unwrap());
        let vault = VaultName::parse("personal.kdbx").unwrap();

        let mut input = Vec::new();
        // Put declaring 128 bytes (> server max 64) followed by a ping that MUST NOT be processed.
        input.extend(
            encode_client_request(&ClientRequest::Put {
                id: RequestId::new(10),
                vault,
                expected_sha256: None,
                body_bytes: BodyBytes::new(128).unwrap(),
            })
            .unwrap(),
        );
        input.extend(
            encode_client_request(&ClientRequest::Ping {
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
        let msg = decode_server_message(&bytes).unwrap();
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
    fn read_header_frame_exact_boundaries_chunking_and_errors() {
        // Clean EOF at 0 bytes -> Eof.
        assert_eq!(
            read_header_frame(&mut Cursor::new(Vec::<u8>::new())).unwrap(),
            ReadFrameOutcome::Eof
        );

        // Truncated 1-byte and 3-byte prefixes -> InvalidFraming.
        assert_eq!(
            read_header_frame(&mut Cursor::new(vec![0x00])).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming)
        );
        assert_eq!(
            read_header_frame(&mut Cursor::new(vec![0x00, 0x00, 0x00])).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming)
        );

        // Zero-length prefix -> InvalidFraming.
        assert_eq!(
            read_header_frame(&mut Cursor::new(vec![0x00, 0x00, 0x00, 0x00])).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming)
        );

        // Oversized prefix (> MAX_HEADER_BYTES and u32::MAX) -> HeaderTooLarge without reading body.
        let over_len = u32::try_from(MAX_HEADER_BYTES).unwrap().saturating_add(1);
        assert_eq!(
            read_header_frame(&mut Cursor::new(over_len.to_be_bytes().to_vec())).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::HeaderTooLarge)
        );
        assert_eq!(
            read_header_frame(&mut Cursor::new(u32::MAX.to_be_bytes().to_vec())).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::HeaderTooLarge)
        );

        // Exact MAX_HEADER_BYTES across chunked prefix + chunked payload with EINTR.
        let prefix = encode_frame_prefix(MAX_HEADER_BYTES).unwrap();
        let mut reader = ChunkedInterruptRead {
            interrupted_once: false,
            fail_after_chunks: None,
            chunks: vec![
                prefix[..1].to_vec(),
                prefix[1..].to_vec(),
                vec![0x11; 8_000],
                vec![0x22; MAX_HEADER_BYTES - 8_000],
            ],
            index: 0,
            offset: 0,
        };
        let ReadFrameOutcome::Payload(exact) = read_header_frame(&mut reader).unwrap() else {
            panic!("exact MAX_HEADER_BYTES frame must succeed");
        };
        assert_eq!(exact.len(), MAX_HEADER_BYTES);
        assert!(exact[..8_000].iter().all(|&b| b == 0x11));
        assert!(exact[8_000..].iter().all(|&b| b == 0x22));

        // Valid prefix followed by immediate EOF (0 payload bytes) -> InvalidFraming.
        let len10 = encode_frame_prefix(10).unwrap();
        assert_eq!(
            read_header_frame(&mut Cursor::new(len10.to_vec())).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming)
        );

        // Valid prefix followed by truncated payload (4 of 10 bytes) -> InvalidFraming.
        let mut partial = len10.to_vec();
        partial.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            read_header_frame(&mut Cursor::new(partial)).unwrap(),
            ReadFrameOutcome::Protocol(ProtocolError::InvalidFraming)
        );

        // Non-Interrupted I/O error during prefix read propagates immediately.
        let mut failing_prefix = ChunkedInterruptRead {
            interrupted_once: true,
            fail_after_chunks: Some(io::ErrorKind::PermissionDenied),
            chunks: Vec::new(),
            index: 0,
            offset: 0,
        };
        let err = read_header_frame(&mut failing_prefix).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Non-Interrupted I/O error during payload read propagates immediately.
        let mut failing_payload = ChunkedInterruptRead {
            interrupted_once: true,
            fail_after_chunks: Some(io::ErrorKind::PermissionDenied),
            chunks: vec![encode_frame_prefix(8).unwrap().to_vec(), vec![0xAA; 3]],
            index: 0,
            offset: 0,
        };
        let err = read_header_frame(&mut failing_payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn closes_immediately_on_zero_or_truncated_frame_prefix() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());

        // Zero-length prefix followed by a valid Ping that MUST NOT be processed.
        let mut input = vec![0x00, 0x00, 0x00, 0x00];
        input.extend(
            encode_client_request(&ClientRequest::Ping {
                id: RequestId::new(99),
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
        let msg = decode_server_message(&bytes).unwrap();
        assert!(matches!(
            msg,
            ServerMessage::Error {
                id: None,
                error: ErrorCode::BadRequest,
                current: None,
                ..
            }
        ));
    }

    #[test]
    fn run_session_treats_broken_pipe_as_clean_disconnect_and_propagates_other_io_errors() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());
        let ping = encode_client_request(&ClientRequest::Ping {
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
                encode_client_request(&ClientRequest::Subscribe {
                    id: RequestId::new(u64::try_from(i + 1).unwrap()),
                    vault,
                })
                .unwrap(),
            );
        }
        // Re-subscribing to an existing vault at cap must SUCCEED.
        input.extend(
            encode_client_request(&ClientRequest::Subscribe {
                id: RequestId::new(10_000),
                vault: VaultName::parse("v0.kdbx").unwrap(),
            })
            .unwrap(),
        );
        // Subscribing to a brand-new 257th vault must FAIL with BadRequest.
        input.extend(
            encode_client_request(&ClientRequest::Subscribe {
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
        let mut cursor = Cursor::new(bytes);
        let mut messages = Vec::new();
        while let Some(msg) = read_server_frame(&mut cursor) {
            messages.push(msg);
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
