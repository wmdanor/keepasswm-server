//! Single storage choke point: containment, symlink-safe file I/O, `flock` CAS,
//! streaming SHA-256, KDBX header validation, and immutable backup rotation.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use keepasswm_core_sync_protocol::{
    BodyBytes, MIN_KDBX_BYTES, VaultHash, VaultName, VaultStat, validate_kdbx_header,
};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, fchmod, flock, fstat, fsync,
    linkat, mkdirat, openat, renameat, renameat_with, unlinkat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::{Date, Duration, Month, OffsetDateTime, Time, UtcOffset};

/// Directory name inside `--data-dir` holding immutable encrypted backup copies.
pub const BACKUPS_DIR_NAME: &str = ".backups";

/// Lock file name inside `--data-dir` serializing vault reads/writes via `flock`.
pub const LOCK_FILE_NAME: &str = ".keepasswm-server.lock";

/// Streaming I/O chunk size (64 KiB) to avoid buffering entire vaults in RAM.
const STREAM_CHUNK_BYTES: usize = 65_536;

/// Maximum retry attempts when generating unique temp or backup filenames.
const MAX_UNIQUE_NAME_ATTEMPTS: u32 = 10_000;

/// Exact ASCII length of UTC ISO-8601 managed backup names (`YYYY-MM-DD_HH-MM-SS.mmmZ_<8hex>.kdbx`).
const MANAGED_BACKUP_NAME_LEN: usize = 38;

/// Exact ASCII length of legacy epoch-based managed backup names (`<20d>-<9d>-<4d>-<8hex>.kdbx`).
const LEGACY_MANAGED_BACKUP_NAME_LEN: usize = 49;

/// Restrictive file mode (`0600`) for vaults, temp files, lock file, and backups.
const MODE_FILE_0600: Mode = Mode::RUSR.union(Mode::WUSR);

/// Restrictive directory mode (`0700`) for `.backups/` and per-vault backup dirs.
const MODE_DIR_0700: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);

/// Group-writable or world-writable permission bits refused on `--data-dir`.
const MODE_GROUP_OR_OTHER_WRITE: Mode = Mode::WGRP.union(Mode::WOTH);

/// Open flags for pinning a directory descriptor without following symlinks.
const FLAGS_OPEN_DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Open flags for reading a vault file without following symlinks or blocking on FIFOs.
const FLAGS_OPEN_VAULT_RO: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Open flags for creating an exclusive private temporary file.
const FLAGS_CREATE_TEMP: OFlags = OFlags::CREATE
    .union(OFlags::EXCL)
    .union(OFlags::RDWR)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Open flags for opening/creating the `flock` lock file without following symlinks.
const FLAGS_OPEN_LOCK: OFlags = OFlags::CREATE
    .union(OFlags::RDWR)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Process-local monotonic counter for unique temporary file names.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Pinned read-only snapshot returned by [`Storage::open_for_get`].
///
/// The open [`File`] is positioned at byte offset `0` and pinned to the exact
/// inode whose `sha256`, `body_bytes`, and `mtime` were computed under a shared lock,
/// eliminating TOCTOU between the `GetOk` header and streamed body bytes.
#[derive(Debug)]
pub struct GetSnapshot {
    /// Open read-only file descriptor positioned at offset 0.
    pub file: File,
    /// SHA-256 digest of the exact file contents.
    pub sha256: VaultHash,
    /// Validated byte length of the file.
    pub body_bytes: BodyBytes,
    /// Whole UTC Unix epoch modification timestamp in seconds.
    pub mtime: i64,
}

/// Result of an atomic compare-and-swap `put` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// Vault was created or replaced atomically with new bytes.
    Committed(VaultStat),
    /// Uploaded bytes matched the already-stored vault identically (no write or backup churn).
    Unchanged(VaultStat),
    /// `expected_sha256` did not match the current vault state; contains current stat.
    Conflict(VaultStat),
}

/// Errors produced by storage operations.
#[derive(Debug)]
pub enum StorageError {
    /// Requested vault file does not exist.
    NotFound,
    /// Upload or stored vault exceeds configured `max_vault_bytes`.
    TooLarge,
    /// Drained `put` body failed KDBX header validation (or stored vault is smaller/invalid KDBX).
    InvalidKdbx,
    /// Client stream reached EOF before sending the declared `body_bytes`.
    TruncatedBody,
    /// I/O error before or while draining a `put` body (unread bytes may remain on stream).
    StreamIo(io::Error),
    /// A vault, lock file, or backup path is a symlink or non-regular file/directory.
    SymlinkOrSpecialFile,
    /// `--data-dir` has unsafe group-writable or world-writable permissions.
    InsecurePermissions,
    /// Startup or post-drain filesystem I/O failure.
    Io(io::Error),
}

impl StorageError {
    /// Returns `true` if the error occurred before a `put` binary body was completely drained,
    /// meaning the caller MUST close the connection to prevent stream desynchronization.
    #[must_use]
    pub const fn requires_put_disconnect(&self) -> bool {
        match self {
            Self::TooLarge | Self::TruncatedBody | Self::StreamIo(_) => true,
            Self::NotFound
            | Self::InvalidKdbx
            | Self::SymlinkOrSpecialFile
            | Self::InsecurePermissions
            | Self::Io(_) => false,
        }
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("vault does not exist"),
            Self::TooLarge => f.write_str("vault exceeds maximum allowed size"),
            Self::InvalidKdbx => f.write_str("invalid KDBX header"),
            Self::TruncatedBody => f.write_str("truncated upload body"),
            Self::StreamIo(err) => write!(f, "upload stream I/O error: {err}"),
            Self::SymlinkOrSpecialFile => f.write_str("symlink or non-regular file rejected"),
            Self::InsecurePermissions => {
                f.write_str("data directory must not be group-writable or world-writable")
            }
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<Errno> for StorageError {
    fn from(value: Errno) -> Self {
        Self::Io(io::Error::from_raw_os_error(value.raw_os_error()))
    }
}

/// Directory-fd-pinned, zero-knowledge encrypted vault store.
#[derive(Debug)]
pub struct Storage {
    data_dir: PathBuf,
    dir_fd: OwnedFd,
    backups_dir_fd: OwnedFd,
    keep_backups: usize,
    max_vault_bytes: BodyBytes,
}

impl Storage {
    /// Opens and validates `data_dir`, rejecting group- or world-writable directories,
    /// and ensures `.backups/` (`0700`) and `.keepasswm-server.lock` (`0600`) exist and
    /// are not symlinks.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `data_dir` does not exist, is not a directory,
    /// has group/world write bits set, or `.backups/` / lock file validation fails.
    pub fn open(
        data_dir: &Path,
        keep_backups: usize,
        max_vault_bytes: BodyBytes,
    ) -> Result<Self, StorageError> {
        let canonical_dir = std::fs::canonicalize(data_dir)?;
        let dir_fd = retry_intr(|| {
            openat(
                rustix::fs::CWD,
                &canonical_dir,
                FLAGS_OPEN_DIR,
                Mode::empty(),
            )
        })
        .map_err(map_open_err)?;

        let dir_stat = fstat(&dir_fd)?;
        if FileType::from_raw_mode(dir_stat.st_mode) != FileType::Directory {
            return Err(StorageError::SymlinkOrSpecialFile);
        }
        if Mode::from_raw_mode(dir_stat.st_mode).intersects(MODE_GROUP_OR_OTHER_WRITE) {
            return Err(StorageError::InsecurePermissions);
        }

        let backups_dir_fd = ensure_private_subdir(&dir_fd, BACKUPS_DIR_NAME)?;

        // Fail fast if an attacker replaced the lock file with a symlink or special file,
        // then sweep any unlocked stale `.tmp-*.part` files left by crashed/SIGTERM'd sessions.
        let startup_lock_fd = open_lock_file(&dir_fd)?;
        retry_intr(|| flock(&startup_lock_fd, FlockOperation::LockExclusive))?;
        sweep_stale_temp_files(&dir_fd)?;
        drop(startup_lock_fd);

        Ok(Self {
            data_dir: canonical_dir,
            dir_fd,
            backups_dir_fd,
            keep_backups,
            max_vault_bytes,
        })
    }

    /// Returns the canonicalized path of `--data-dir`.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the configured maximum vault size.
    #[must_use]
    pub const fn max_vault_bytes(&self) -> BodyBytes {
        self.max_vault_bytes
    }

    /// Computes metadata and SHA-256 for `vault` under a shared `flock`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::SymlinkOrSpecialFile`] if `vault` is a symlink or
    /// non-regular file, or [`StorageError::Io`] on filesystem failure.
    pub fn stat_vault(&self, vault: &VaultName) -> Result<VaultStat, StorageError> {
        let _lock = self.acquire_lock(FlockOperation::LockShared)?;
        match self.open_vault_readonly(vault)? {
            None => Ok(VaultStat::Missing),
            Some((mut file, size, mtime)) => {
                let sha256 = hash_file_exact(&mut file, size)?;
                Ok(VaultStat::Present {
                    sha256,
                    size,
                    mtime,
                })
            }
        }
    }

    /// Opens `vault` for streaming `get`, verifying metadata, KDBX header magic, and
    /// computing SHA-256 under a shared `flock` before returning the rewound open descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the vault does not exist,
    /// [`StorageError::TooLarge`] / [`StorageError::InvalidKdbx`] if stored
    /// size or KDBX header violates protocol bounds, or [`StorageError::SymlinkOrSpecialFile`] /
    /// [`StorageError::Io`] on filesystem errors.
    pub fn open_for_get(&self, vault: &VaultName) -> Result<GetSnapshot, StorageError> {
        let _lock = self.acquire_lock(FlockOperation::LockShared)?;
        let Some((mut file, size, mtime)) = self.open_vault_readonly(vault)? else {
            return Err(StorageError::NotFound);
        };

        if size < MIN_KDBX_BYTES {
            return Err(StorageError::InvalidKdbx);
        }
        if size > self.max_vault_bytes.get() {
            return Err(StorageError::TooLarge);
        }
        let body_bytes = BodyBytes::new(size).map_err(|_| StorageError::TooLarge)?;

        let (sha256, header_bytes) = hash_file_exact_with_header(&mut file, size)?;
        if validate_kdbx_header(&header_bytes).is_err() {
            return Err(StorageError::InvalidKdbx);
        }
        file.seek(SeekFrom::Start(0))?;

        Ok(GetSnapshot {
            file,
            sha256,
            body_bytes,
            mtime,
        })
    }

    /// Performs a streaming, crash-safe atomic compare-and-swap upload.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on size rejection, truncated stream, invalid KDBX header,
    /// symlink rejection, or filesystem I/O error.
    pub fn put_vault<R: Read>(
        &self,
        vault: &VaultName,
        expected_sha256: Option<VaultHash>,
        body_bytes: BodyBytes,
        reader: &mut R,
    ) -> Result<PutOutcome, StorageError> {
        self.put_vault_with_hook(vault, expected_sha256, body_bytes, reader, |_| {})
    }

    /// Identical to [`Self::put_vault`], invoking `on_committed` with the new [`VaultStat`]
    /// immediately after atomic commit and BEFORE releasing the exclusive `flock`.
    ///
    /// Callers use this hook to update in-memory subscription state before any local
    /// `inotify` watcher thread can acquire the shared `flock` and observe the committed file.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on size rejection, truncated stream, invalid KDBX header,
    /// symlink rejection, or filesystem I/O error.
    pub fn put_vault_with_hook<R, F>(
        &self,
        vault: &VaultName,
        expected_sha256: Option<VaultHash>,
        body_bytes: BodyBytes,
        reader: &mut R,
        on_committed: F,
    ) -> Result<PutOutcome, StorageError>
    where
        R: Read,
        F: FnOnce(VaultStat),
    {
        if body_bytes.get() > self.max_vault_bytes.get() {
            return Err(StorageError::TooLarge);
        }

        let (mut tmp_guard, tmp_file, new_hash) =
            stream_validated_kdbx_into_temp(&self.dir_fd, reader, body_bytes.get())?;

        let _lock = self.acquire_lock(FlockOperation::LockExclusive)?;

        match self.open_vault_readonly(vault)? {
            None => {
                if expected_sha256.is_some() {
                    return Ok(PutOutcome::Conflict(VaultStat::Missing));
                }
                retry_intr(|| fsync(&tmp_file))?;
                let committed =
                    self.commit_synced_temp_file(&mut tmp_guard, &tmp_file, vault, new_hash, None)?;
                on_committed(committed);
                Ok(PutOutcome::Committed(committed))
            }
            Some((mut current_file, current_size, current_mtime)) => {
                let current_hash = hash_file_exact(&mut current_file, current_size)?;
                let current_stat = VaultStat::Present {
                    sha256: current_hash,
                    size: current_size,
                    mtime: current_mtime,
                };

                let expected_matches = match expected_sha256 {
                    Some(exp) => bool::from(exp.as_bytes().ct_eq(current_hash.as_bytes())),
                    None => false,
                };
                if !expected_matches {
                    return Ok(PutOutcome::Conflict(current_stat));
                }

                if bool::from(new_hash.as_bytes().ct_eq(current_hash.as_bytes())) {
                    // Exact same ciphertext bytes: avoid redundant backup and inotify churn.
                    on_committed(current_stat);
                    return Ok(PutOutcome::Unchanged(current_stat));
                }

                // Fsync the staged replacement BEFORE creating a backup link, so a failing
                // fsync (e.g. ENOSPC) never creates duplicate backups or evicts genuine history.
                retry_intr(|| fsync(&tmp_file))?;

                let archived_backup = if self.keep_backups > 0 {
                    Some(self.archive_backup(
                        vault,
                        &mut current_file,
                        current_size,
                        current_hash,
                    )?)
                } else {
                    None
                };

                let committed = self.commit_synced_temp_file(
                    &mut tmp_guard,
                    &tmp_file,
                    vault,
                    new_hash,
                    archived_backup.as_ref(),
                )?;

                // Prune older backups ONLY after the new vault version is durably committed,
                // so a failed commit never permanently drops historical backup copies.
                if let Some(archived) = archived_backup {
                    let _ = self.prune_backups(&archived.dir_fd);
                }

                on_committed(committed);
                Ok(PutOutcome::Committed(committed))
            }
        }
    }

    fn commit_synced_temp_file(
        &self,
        tmp_guard: &mut TempFileGuard<'_>,
        tmp_file: &File,
        vault: &VaultName,
        new_hash: VaultHash,
        pending_backup: Option<&ArchivedBackup>,
    ) -> Result<VaultStat, StorageError> {
        if let Err(err) = renameat(&self.dir_fd, &tmp_guard.name, &self.dir_fd, vault.as_str()) {
            if let Some(backup) = pending_backup {
                let _ = unlinkat(&backup.dir_fd, &backup.name, AtFlags::empty());
                let _ = retry_intr(|| fsync(&backup.dir_fd));
            }
            return Err(err.into());
        }
        tmp_guard.disarm();
        retry_intr(|| fsync(&self.dir_fd))?;

        let st = fstat(tmp_file)?;
        let size = u64::try_from(st.st_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative file size"))?;
        let mtime = st.st_mtime;

        Ok(VaultStat::Present {
            sha256: new_hash,
            size,
            mtime,
        })
    }

    fn archive_backup(
        &self,
        vault: &VaultName,
        current_file: &mut File,
        current_size: u64,
        current_hash: VaultHash,
    ) -> Result<ArchivedBackup, StorageError> {
        let vault_backup_dir_name = format!("{}.d", vault.as_str());
        let vault_backup_dir_fd =
            ensure_private_subdir(&self.backups_dir_fd, &vault_backup_dir_name)?;

        let max_existing = max_existing_backup_timestamp(&vault_backup_dir_fd)?;
        let mut ts = next_backup_timestamp(OffsetDateTime::now_utc(), max_existing)?;
        let short_sha8 = format_short_sha8(current_hash.as_bytes());

        let mut archived_name: Option<String> = None;
        for _ in 0..MAX_UNIQUE_NAME_ATTEMPTS {
            let backup_name = format_backup_filename(ts, &short_sha8);
            match linkat(
                &self.dir_fd,
                vault.as_str(),
                &vault_backup_dir_fd,
                &backup_name,
                AtFlags::empty(),
            ) {
                Ok(()) => {
                    archived_name = Some(backup_name);
                    break;
                }
                Err(Errno::EXIST) => {
                    ts = ts.checked_add(Duration::MILLISECOND).ok_or_else(|| {
                        StorageError::Io(io::Error::other("backup timestamp overflow"))
                    })?;
                }
                Err(
                    Errno::XDEV
                    | Errno::MLINK
                    | Errno::PERM
                    | Errno::OPNOTSUPP
                    | Errno::ACCESS
                    | Errno::NOSYS,
                ) => match copy_backup_atomic(
                    &vault_backup_dir_fd,
                    &backup_name,
                    current_file,
                    current_size,
                ) {
                    Ok(()) => {
                        archived_name = Some(backup_name);
                        break;
                    }
                    Err(CopyBackupError::AlreadyExists) => {
                        ts = ts.checked_add(Duration::MILLISECOND).ok_or_else(|| {
                            StorageError::Io(io::Error::other("backup timestamp overflow"))
                        })?;
                    }
                    Err(CopyBackupError::Other(err)) => return Err(err),
                },
                Err(err) => return Err(err.into()),
            }
        }

        let Some(name) = archived_name else {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate unique backup filename",
            )));
        };

        retry_intr(|| fsync(&vault_backup_dir_fd))?;
        Ok(ArchivedBackup {
            dir_fd: vault_backup_dir_fd,
            name,
        })
    }

    fn prune_backups(&self, vault_backup_dir_fd: &OwnedFd) -> Result<(), StorageError> {
        let mut dir = Dir::read_from(vault_backup_dir_fd)?;
        dir.rewind();
        let mut backups = BTreeSet::new();
        while let Some(entry_res) = dir.read() {
            let entry = entry_res?;
            if entry.file_type() == FileType::Directory {
                continue;
            }
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if is_managed_backup_name(name) {
                backups.insert(name.to_owned());
            }
        }

        let mut pruned_any = false;
        while backups.len() > self.keep_backups {
            let Some(oldest) = backups.pop_first() else {
                break;
            };
            match unlinkat(vault_backup_dir_fd, &oldest, AtFlags::empty()) {
                Ok(()) => pruned_any = true,
                Err(Errno::NOENT) => {}
                Err(err) => return Err(err.into()),
            }
        }

        if pruned_any {
            retry_intr(|| fsync(vault_backup_dir_fd))?;
        }
        Ok(())
    }

    fn open_vault_readonly(
        &self,
        vault: &VaultName,
    ) -> Result<Option<(File, u64, i64)>, StorageError> {
        let fd = match retry_intr(|| {
            openat(
                &self.dir_fd,
                vault.as_str(),
                FLAGS_OPEN_VAULT_RO,
                Mode::empty(),
            )
        }) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(err) => return Err(map_open_err(err)),
        };

        let st = fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(StorageError::SymlinkOrSpecialFile);
        }

        let size = u64::try_from(st.st_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative file size"))?;
        let mtime = st.st_mtime;

        Ok(Some((File::from(fd), size, mtime)))
    }

    fn acquire_lock(&self, op: FlockOperation) -> Result<FileLockGuard, StorageError> {
        let fd = open_lock_file(&self.dir_fd)?;
        retry_intr(|| flock(&fd, op))?;
        Ok(FileLockGuard { _fd: fd })
    }
}

struct FileLockGuard {
    _fd: OwnedFd,
}

struct ArchivedBackup {
    dir_fd: OwnedFd,
    name: String,
}

struct TempFileGuard<'dir> {
    dir_fd: &'dir OwnedFd,
    name: String,
    disarmed: bool,
}

impl<'dir> TempFileGuard<'dir> {
    fn create(dir_fd: &'dir OwnedFd, prefix: &str) -> Result<(Self, File), StorageError> {
        let pid = std::process::id();
        for _ in 0..MAX_UNIQUE_NAME_ATTEMPTS {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("{prefix}-{pid}-{seq}.part");
            match retry_intr(|| openat(dir_fd, &name, FLAGS_CREATE_TEMP, MODE_FILE_0600)) {
                Ok(fd) => {
                    let guard = Self {
                        dir_fd,
                        name,
                        disarmed: false,
                    };
                    // Enforce 0600 regardless of process umask and hold an exclusive flock on
                    // the temp file so startup sweeps never unlink an active upload.
                    retry_intr(|| fchmod(&fd, MODE_FILE_0600))?;
                    retry_intr(|| flock(&fd, FlockOperation::NonBlockingLockExclusive))?;
                    return Ok((guard, File::from(fd)));
                }
                Err(Errno::EXIST) => {}
                Err(err) => return Err(map_open_err(err)),
            }
        }
        Err(StorageError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temporary file",
        )))
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = unlinkat(self.dir_fd, &self.name, AtFlags::empty());
        }
    }
}

#[derive(Debug)]
enum CopyBackupError {
    AlreadyExists,
    Other(StorageError),
}

fn normalize_backup_timestamp(ts: OffsetDateTime) -> OffsetDateTime {
    let floored = ts.to_offset(UtcOffset::UTC).max(OffsetDateTime::UNIX_EPOCH);
    let ms_nanos = u32::from(floored.millisecond()).saturating_mul(1_000_000);
    floored.replace_nanosecond(ms_nanos).unwrap_or(floored)
}

fn next_backup_timestamp(
    now: OffsetDateTime,
    max_existing: Option<OffsetDateTime>,
) -> Result<OffsetDateTime, StorageError> {
    let candidate = normalize_backup_timestamp(now);
    match max_existing.map(normalize_backup_timestamp) {
        Some(latest) if candidate <= latest => latest
            .checked_add(Duration::MILLISECOND)
            .ok_or_else(|| StorageError::Io(io::Error::other("backup timestamp overflow"))),
        Some(_) | None => Ok(candidate),
    }
}

fn format_backup_filename(ts: OffsetDateTime, short_sha8: &str) -> String {
    let normalized = normalize_backup_timestamp(ts);
    let year = normalized.year();
    let month = u8::from(normalized.month());
    let day = normalized.day();
    let hour = normalized.hour();
    let minute = normalized.minute();
    let second = normalized.second();
    let milli = normalized.millisecond();
    format!(
        "{year:04}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}.{milli:03}Z_{short_sha8}.kdbx"
    )
}

fn max_existing_backup_timestamp(
    vault_backup_dir_fd: &OwnedFd,
) -> Result<Option<OffsetDateTime>, StorageError> {
    let mut dir = Dir::read_from(vault_backup_dir_fd)?;
    dir.rewind();
    let mut max_ts: Option<OffsetDateTime> = None;
    while let Some(entry_res) = dir.read() {
        let entry = entry_res?;
        if entry.file_type() == FileType::Directory {
            continue;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if let Some(ts) = parse_iso_backup_timestamp(name) {
            max_ts = Some(match max_ts {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
    }
    Ok(max_ts)
}

fn parse_ascii_digits<T: std::str::FromStr>(slice: &str) -> Option<T> {
    slice
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| slice.parse().ok())
        .flatten()
}

/// Parses the UTC timestamp from a managed backup filename matching
/// `YYYY-MM-DD_HH-MM-SS.mmmZ_<8hex>.kdbx` (`1970..=9999`).
fn parse_iso_backup_timestamp(name: &str) -> Option<OffsetDateTime> {
    let bytes = name.as_bytes();
    if bytes.len() != MANAGED_BACKUP_NAME_LEN || bytes.get(33..38) != Some(b".kdbx") {
        return None;
    }
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'_')
        || bytes.get(13) != Some(&b'-')
        || bytes.get(16) != Some(&b'-')
        || bytes.get(19) != Some(&b'.')
        || bytes.get(23) != Some(&b'Z')
        || bytes.get(24) != Some(&b'_')
    {
        return None;
    }
    let sha8 = bytes.get(25..33)?;
    if !sha8.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }

    let year: i32 = parse_ascii_digits(name.get(0..4)?)?;
    if year < 1970 {
        return None;
    }
    let month_num: u8 = parse_ascii_digits(name.get(5..7)?)?;
    let day: u8 = parse_ascii_digits(name.get(8..10)?)?;
    let hour: u8 = parse_ascii_digits(name.get(11..13)?)?;
    let minute: u8 = parse_ascii_digits(name.get(14..16)?)?;
    let second: u8 = parse_ascii_digits(name.get(17..19)?)?;
    let milli: u16 = parse_ascii_digits(name.get(20..23)?)?;

    let month = Month::try_from(month_num).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms_milli(hour, minute, second, milli).ok()?;
    Some(OffsetDateTime::new_utc(date, time))
}

/// Returns `true` iff `name` strictly matches the legacy `<20d>-<9d>-<4d>-<8hex>.kdbx` format.
fn is_legacy_managed_backup_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != LEGACY_MANAGED_BACKUP_NAME_LEN || bytes.get(44..49) != Some(b".kdbx") {
        return false;
    }
    let Some(secs) = bytes.get(0..20) else {
        return false;
    };
    let Some(nanos) = bytes.get(21..30) else {
        return false;
    };
    let Some(seq) = bytes.get(31..35) else {
        return false;
    };
    let Some(sha8) = bytes.get(36..44) else {
        return false;
    };

    bytes.get(20) == Some(&b'-')
        && bytes.get(30) == Some(&b'-')
        && bytes.get(35) == Some(&b'-')
        && secs.iter().all(u8::is_ascii_digit)
        && nanos.iter().all(u8::is_ascii_digit)
        && seq.iter().all(u8::is_ascii_digit)
        && sha8.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` iff `name` strictly matches either the current UTC ISO-8601 format
/// (`YYYY-MM-DD_HH-MM-SS.mmmZ_<8hex>.kdbx`) or the legacy epoch format
/// (`<20d>-<9d>-<4d>-<8hex>.kdbx`).
fn is_managed_backup_name(name: &str) -> bool {
    parse_iso_backup_timestamp(name).is_some() || is_legacy_managed_backup_name(name)
}

/// Maximum consecutive `EINTR` retries before surfacing the interruption error.
const MAX_EINTR_RETRIES: u32 = 1_024;

/// Reads from `reader` into `buf`, retrying transparently on [`io::ErrorKind::Interrupted`].
pub(crate) fn read_retry_intr<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut last_err: Option<io::Error> = None;
    for _ in 0..=MAX_EINTR_RETRIES {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "interrupted")))
}

fn ensure_private_subdir(parent_fd: &OwnedFd, name: &str) -> Result<OwnedFd, StorageError> {
    match mkdirat(parent_fd, name, MODE_DIR_0700) {
        Ok(()) => retry_intr(|| fsync(parent_fd))?,
        Err(Errno::EXIST) => {}
        Err(err) => return Err(err.into()),
    }

    let fd = retry_intr(|| openat(parent_fd, name, FLAGS_OPEN_DIR, Mode::empty()))
        .map_err(map_open_err)?;

    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(StorageError::SymlinkOrSpecialFile);
    }

    if Mode::from_raw_mode(st.st_mode) != MODE_DIR_0700 {
        retry_intr(|| fchmod(&fd, MODE_DIR_0700))?;
    }
    Ok(fd)
}

fn open_lock_file(dir_fd: &OwnedFd) -> Result<OwnedFd, StorageError> {
    let fd = retry_intr(|| openat(dir_fd, LOCK_FILE_NAME, FLAGS_OPEN_LOCK, MODE_FILE_0600))
        .map_err(map_open_err)?;

    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(StorageError::SymlinkOrSpecialFile);
    }

    if Mode::from_raw_mode(st.st_mode) != MODE_FILE_0600 {
        retry_intr(|| fchmod(&fd, MODE_FILE_0600))?;
    }
    Ok(fd)
}

/// Returns `true` iff `name` strictly matches a managed upload temp filename
/// (`.tmp-<pid>-<seq>.part`).
fn is_managed_temp_name(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(".tmp-")
        .and_then(|s| s.strip_suffix(".part"))
    else {
        return false;
    };
    let Some((pid, seq)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Removes stale `.tmp-<pid>-<seq>.part` files in `dir_fd` whose per-file `flock`
/// is no longer held by any live upload process.
///
/// Callers MUST hold an exclusive `flock` on `.keepasswm-server.lock` so no concurrent
/// session is inside the `openat` -> `flock` temp-file creation window.
fn sweep_stale_temp_files(dir_fd: &OwnedFd) -> Result<(), StorageError> {
    let mut dir = Dir::read_from(dir_fd)?;
    dir.rewind();
    let mut candidates = Vec::new();
    while let Some(entry_res) = dir.read() {
        let entry = entry_res?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if is_managed_temp_name(name) {
            candidates.push(name.to_owned());
        }
    }

    for name in candidates {
        let fd = match retry_intr(|| openat(dir_fd, &name, FLAGS_OPEN_VAULT_RO, Mode::empty())) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => continue,
            Err(err) => return Err(err.into()),
        };
        let st = fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        match retry_intr(|| flock(&fd, FlockOperation::NonBlockingLockExclusive)) {
            Ok(()) => match unlinkat(dir_fd, &name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(err) => return Err(err.into()),
            },
            Err(Errno::WOULDBLOCK) => {
                // Live upload still holds this temp file's flock; leave it untouched.
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Validates the leading 12-byte KDBX header before creating a temp file on disk;
/// if invalid, drains remaining `body_bytes` into a discard buffer so the wire stream
/// stays synchronized without writing up to 64 MiB of rejected bytes to disk.
fn stream_validated_kdbx_into_temp<'dir, R: Read>(
    dir_fd: &'dir OwnedFd,
    reader: &mut R,
    body_bytes: u64,
) -> Result<(TempFileGuard<'dir>, File, VaultHash), StorageError> {
    let mut header = [0u8; 12];
    let mut filled: usize = 0;
    let mut remaining = body_bytes;

    while filled < header.len() {
        let Some(slice) = header.get_mut(filled..) else {
            return Err(StorageError::StreamIo(io::Error::other(
                "invalid header buffer slice",
            )));
        };
        let n = read_retry_intr(reader, slice).map_err(StorageError::StreamIo)?;
        if n == 0 {
            return Err(StorageError::TruncatedBody);
        }
        filled = filled.saturating_add(n);
        let n_u64 = u64::try_from(n).map_err(|_| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            ))
        })?;
        remaining = remaining.checked_sub(n_u64).ok_or_else(|| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "remaining underflow",
            ))
        })?;
    }

    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    if validate_kdbx_header(&header).is_err() {
        drain_discard_exact(reader, &mut buf, remaining)?;
        return Err(StorageError::InvalidKdbx);
    }

    // Hold a brief shared lock on `.keepasswm-server.lock` across temp creation + per-file
    // flock so a concurrent startup sweep (which holds the exclusive lock) can never observe
    // a newly created temp file before its per-file flock is acquired.
    let (tmp_guard, mut tmp_file) = {
        let lock_fd = open_lock_file(dir_fd).map_err(promote_to_stream_io)?;
        retry_intr(|| flock(&lock_fd, FlockOperation::LockShared))
            .map_err(|e| promote_to_stream_io(e.into()))?;
        TempFileGuard::create(dir_fd, ".tmp").map_err(promote_to_stream_io)?
    };
    let mut hasher = Sha256::new();
    hasher.update(header);
    tmp_file
        .write_all(&header)
        .map_err(StorageError::StreamIo)?;

    while remaining > 0 {
        let max_chunk = u64::try_from(buf.len()).unwrap_or(65_536);
        let want = usize::try_from(remaining.min(max_chunk)).unwrap_or(1);
        let Some(slice) = buf.get_mut(..want) else {
            return Err(StorageError::StreamIo(io::Error::other(
                "invalid stream buffer slice",
            )));
        };

        let n = read_retry_intr(reader, slice).map_err(StorageError::StreamIo)?;
        if n == 0 {
            return Err(StorageError::TruncatedBody);
        }

        let Some(chunk) = slice.get(..n) else {
            return Err(StorageError::StreamIo(io::Error::other(
                "read exceeded buffer length",
            )));
        };

        hasher.update(chunk);
        tmp_file.write_all(chunk).map_err(StorageError::StreamIo)?;

        let n_u64 = u64::try_from(n).map_err(|_| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            ))
        })?;
        remaining = remaining.checked_sub(n_u64).ok_or_else(|| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "remaining underflow",
            ))
        })?;
    }

    tmp_file.flush()?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((tmp_guard, tmp_file, VaultHash::from_bytes(digest)))
}

fn drain_discard_exact<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    mut remaining: u64,
) -> Result<(), StorageError> {
    let max_chunk = u64::try_from(buf.len()).unwrap_or(65_536);
    while remaining > 0 {
        let want = usize::try_from(remaining.min(max_chunk)).unwrap_or(1);
        let Some(slice) = buf.get_mut(..want) else {
            return Err(StorageError::StreamIo(io::Error::other(
                "invalid discard buffer slice",
            )));
        };
        let n = read_retry_intr(reader, slice).map_err(StorageError::StreamIo)?;
        if n == 0 {
            return Err(StorageError::TruncatedBody);
        }
        let n_u64 = u64::try_from(n).map_err(|_| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            ))
        })?;
        remaining = remaining.checked_sub(n_u64).ok_or_else(|| {
            StorageError::StreamIo(io::Error::new(
                io::ErrorKind::InvalidData,
                "remaining underflow",
            ))
        })?;
    }
    Ok(())
}

fn hash_file_exact(file: &mut File, expected_size: u64) -> Result<VaultHash, StorageError> {
    let (hash, _header) = hash_file_exact_with_header(file, expected_size)?;
    Ok(hash)
}

fn hash_file_exact_with_header(
    file: &mut File,
    expected_size: u64,
) -> Result<(VaultHash, [u8; 12]), StorageError> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut header = [0u8; 12];
    let mut header_filled: usize = 0;
    let mut total: u64 = 0;

    loop {
        let n = read_retry_intr(file, &mut buf)?;
        if n == 0 {
            break;
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(StorageError::Io(io::Error::other(
                "read exceeded buffer length",
            )));
        };
        if let Some(rest) = header.get_mut(header_filled..)
            && !rest.is_empty()
        {
            let take = rest.len().min(chunk.len());
            if let (Some(dst), Some(src)) = (rest.get_mut(..take), chunk.get(..take)) {
                dst.copy_from_slice(src);
                header_filled = header_filled.saturating_add(take);
            }
        }
        hasher.update(chunk);
        let n_u64 = u64::try_from(n)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk length overflow"))?;
        total = total
            .checked_add(n_u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file size overflow"))?;
        if total > expected_size {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "vault file grew during read",
            )));
        }
    }

    if total != expected_size {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "vault file size changed during read",
        )));
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((VaultHash::from_bytes(digest), header))
}

fn copy_backup_atomic(
    vault_backup_dir_fd: &OwnedFd,
    backup_name: &str,
    src_file: &mut File,
    expected_size: u64,
) -> Result<(), CopyBackupError> {
    src_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| CopyBackupError::Other(e.into()))?;
    let (mut tmp_guard, mut tmp_file) =
        TempFileGuard::create(vault_backup_dir_fd, ".tmp-bak").map_err(CopyBackupError::Other)?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut copied: u64 = 0;

    loop {
        let n =
            read_retry_intr(src_file, &mut buf).map_err(|e| CopyBackupError::Other(e.into()))?;
        if n == 0 {
            break;
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(CopyBackupError::Other(StorageError::Io(io::Error::other(
                "read exceeded buffer length",
            ))));
        };
        tmp_file
            .write_all(chunk)
            .map_err(|e| CopyBackupError::Other(e.into()))?;
        let n_u64 = u64::try_from(n).map_err(|_| {
            CopyBackupError::Other(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            )))
        })?;
        copied = copied.checked_add(n_u64).ok_or_else(|| {
            CopyBackupError::Other(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup copy overflow",
            )))
        })?;
        if copied > expected_size {
            return Err(CopyBackupError::Other(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup source grew during copy",
            ))));
        }
    }

    if copied != expected_size {
        return Err(CopyBackupError::Other(StorageError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "backup source size mismatch",
        ))));
    }

    tmp_file
        .flush()
        .map_err(|e| CopyBackupError::Other(e.into()))?;
    retry_intr(|| fsync(&tmp_file)).map_err(|e| CopyBackupError::Other(e.into()))?;
    match renameat_with(
        vault_backup_dir_fd,
        &tmp_guard.name,
        vault_backup_dir_fd,
        backup_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            tmp_guard.disarm();
            Ok(())
        }
        Err(Errno::EXIST) => Err(CopyBackupError::AlreadyExists),
        Err(err) => Err(CopyBackupError::Other(err.into())),
    }
}

fn format_short_sha8(digest: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(8);
    for byte in digest.iter().take(4) {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn promote_to_stream_io(err: StorageError) -> StorageError {
    match err {
        StorageError::Io(io_err) | StorageError::StreamIo(io_err) => StorageError::StreamIo(io_err),
        other @ (StorageError::NotFound
        | StorageError::TooLarge
        | StorageError::InvalidKdbx
        | StorageError::TruncatedBody
        | StorageError::SymlinkOrSpecialFile
        | StorageError::InsecurePermissions) => {
            StorageError::StreamIo(io::Error::other(other.to_string()))
        }
    }
}

fn map_open_err(err: Errno) -> StorageError {
    if err == Errno::LOOP || err == Errno::NOTDIR {
        StorageError::SymlinkOrSpecialFile
    } else {
        StorageError::from(err)
    }
}

fn retry_intr<T, F>(mut op: F) -> Result<T, Errno>
where
    F: FnMut() -> Result<T, Errno>,
{
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(Errno::INTR) => {}
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use super::*;

    fn sample_kdbx(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
        ];
        out.extend_from_slice(payload);
        out
    }

    fn vname(raw: &str) -> VaultName {
        VaultName::parse(raw).unwrap()
    }

    fn blen(bytes: &[u8]) -> BodyBytes {
        BodyBytes::new(u64::try_from(bytes.len()).unwrap()).unwrap()
    }

    struct InterruptOnceReader {
        calls: u32,
        interrupted: bool,
        payload: Vec<u8>,
        offset: usize,
        fail_after: bool,
    }

    impl Read for InterruptOnceReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls = self.calls.saturating_add(1);
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if self.offset >= self.payload.len() {
                if self.fail_after {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "boom"));
                }
                return Ok(0);
            }
            let remaining = &self.payload[self.offset..];
            let take = remaining.len().min(buf.len());
            buf[..take].copy_from_slice(&remaining[..take]);
            self.offset = self.offset.saturating_add(take);
            Ok(take)
        }
    }

    struct AlwaysInterruptReader {
        calls: u32,
    }

    impl Read for AlwaysInterruptReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.calls = self.calls.saturating_add(1);
            Err(io::Error::new(io::ErrorKind::Interrupted, "always EINTR"))
        }
    }

    #[test]
    fn read_retry_intr_retries_eintr_and_surfaces_other_errors() {
        let mut reader = InterruptOnceReader {
            calls: 0,
            interrupted: false,
            payload: b"hello".to_vec(),
            offset: 0,
            fail_after: true,
        };
        let mut buf = [0u8; 8];
        let n = read_retry_intr(&mut reader, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(reader.calls, 2);

        let err = read_retry_intr(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(reader.calls, 3);

        // Bounded EINTR retry cap prevents infinite hangs under signal storms.
        let mut always = AlwaysInterruptReader { calls: 0 };
        let err = read_retry_intr(&mut always, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(always.calls, MAX_EINTR_RETRIES + 1);
    }

    #[test]
    fn create_stat_get_update_conflict_and_backup_rotation() {
        let dir = TempDir::new().unwrap();
        let store = Storage::open(dir.path(), 3, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        let vault = vname("personal.kdbx");

        assert_eq!(store.stat_vault(&vault).unwrap(), VaultStat::Missing);
        assert!(matches!(
            store.open_for_get(&vault),
            Err(StorageError::NotFound)
        ));

        let v1 = sample_kdbx(b"version-1");
        let mut cur = Cursor::new(&v1);
        let PutOutcome::Committed(s1) = store.put_vault(&vault, None, blen(&v1), &mut cur).unwrap()
        else {
            panic!("expected committed");
        };
        assert!(s1.exists());
        assert_eq!(s1.size(), u64::try_from(v1.len()).unwrap());

        let vault_mode = std::fs::metadata(dir.path().join("personal.kdbx"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(vault_mode, 0o600);
        let backups_mode = std::fs::metadata(dir.path().join(BACKUPS_DIR_NAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(backups_mode, 0o700);

        // Same-hash put is a no-op with zero backups created.
        let mut cur = Cursor::new(&v1);
        let outcome = store
            .put_vault(&vault, s1.sha256(), blen(&v1), &mut cur)
            .unwrap();
        assert_eq!(outcome, PutOutcome::Unchanged(s1));
        assert!(
            !dir.path()
                .join(BACKUPS_DIR_NAME)
                .join("personal.kdbx.d")
                .exists()
        );

        // Wrong expected hash triggers Conflict and preserves v1.
        let v_bad = sample_kdbx(b"conflict-attempt");
        let mut cur = Cursor::new(&v_bad);
        let outcome = store
            .put_vault(&vault, None, blen(&v_bad), &mut cur)
            .unwrap();
        assert_eq!(outcome, PutOutcome::Conflict(s1));

        // Seed an admin-created subdirectory, custom .kdbx file, and a legacy managed backup
        // inside .backups/personal.kdbx.d/ to prove prune_backups ignores admin files, never
        // fails with EISDIR, and cleanly prunes legacy epoch backups first.
        let vault_bak_dir = dir.path().join(BACKUPS_DIR_NAME).join("personal.kdbx.d");
        std::fs::create_dir_all(vault_bak_dir.join("keep.kdbx")).unwrap();
        std::fs::write(vault_bak_dir.join("manual.kdbx"), b"admin-note").unwrap();
        let legacy_backup = "00000000001766700000-123456789-0000-deadbeef.kdbx";
        std::fs::write(vault_bak_dir.join(legacy_backup), b"legacy-backup").unwrap();

        // 5 sequential updates retain exactly 3 newest managed backups (legacy + oldest pruned)
        // in strict chronological order with matching short sha8 suffixes.
        let mut prev_hash = s1.sha256();
        let mut archived_prefixes = Vec::new();
        for i in 2..=6u8 {
            archived_prefixes.push(prev_hash.unwrap().to_hex_string()[..8].to_owned());
            let bytes = sample_kdbx(&[b'v', i]);
            let mut cur = Cursor::new(&bytes);
            let PutOutcome::Committed(st) = store
                .put_vault(&vault, prev_hash, blen(&bytes), &mut cur)
                .unwrap()
            else {
                panic!("expected committed");
            };
            prev_hash = st.sha256();
        }

        assert!(vault_bak_dir.join("keep.kdbx").is_dir());
        assert!(vault_bak_dir.join("manual.kdbx").is_file());
        assert!(
            !vault_bak_dir.join(legacy_backup).exists(),
            "legacy managed backup should be pruned first"
        );

        let mut managed_backup_files: Vec<_> = std::fs::read_dir(&vault_bak_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| is_managed_backup_name(name))
            .collect();
        managed_backup_files.sort();
        assert_eq!(managed_backup_files.len(), 3);
        for (name, expected_prefix) in managed_backup_files
            .iter()
            .zip(archived_prefixes.iter().skip(2))
        {
            assert!(
                parse_iso_backup_timestamp(name).is_some(),
                "expected UTC ISO-8601 backup filename, got: {name}"
            );
            assert!(
                name.ends_with(&format!("_{expected_prefix}.kdbx")),
                "expected backup {name} to correspond to archived sha8 {expected_prefix}"
            );
        }

        // open_for_get reads latest bytes matching sha256.
        let mut snap = store.open_for_get(&vault).unwrap();
        assert_eq!(Some(snap.sha256), prev_hash);
        let mut downloaded = Vec::new();
        snap.file.read_to_end(&mut downloaded).unwrap();
        assert_eq!(downloaded, sample_kdbx(&[b'v', 6]));
    }

    #[test]
    fn backup_timestamp_normalization_formatting_and_monotonic_stepping() {
        assert_eq!(
            format_short_sha8(&[
                0x01, 0x23, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0
            ]),
            "0123abcd"
        );
        let non_utc = OffsetDateTime::new_in_offset(
            Date::from_calendar_date(2026, Month::December, 29).unwrap(),
            Time::from_hms_nano(23, 30, 15, 482_987_654).unwrap(),
            UtcOffset::from_hms(2, 0, 0).unwrap(),
        );
        let normalized = normalize_backup_timestamp(non_utc);
        assert_eq!(normalized.offset(), UtcOffset::UTC);
        assert_eq!(normalized.hour(), 21);
        assert_eq!(normalized.nanosecond(), 482_000_000);
        assert_eq!(
            format_backup_filename(non_utc, "a1b2c3d4"),
            "2026-12-29_21-30-15.482Z_a1b2c3d4.kdbx"
        );

        let pre_epoch = OffsetDateTime::new_utc(
            Date::from_calendar_date(1969, Month::December, 31).unwrap(),
            Time::from_hms_milli(23, 59, 59, 999).unwrap(),
        );
        assert_eq!(
            normalize_backup_timestamp(pre_epoch),
            OffsetDateTime::UNIX_EPOCH
        );
        assert_eq!(
            format_backup_filename(OffsetDateTime::UNIX_EPOCH, "00000000"),
            "1970-01-01_00-00-00.000Z_00000000.kdbx"
        );

        // Monotonic stepping: advances +1ms on equal or older timestamps, preserves newer ones.
        let t1 = next_backup_timestamp(normalized, None).unwrap();
        assert_eq!(t1, normalized);
        let t2 = next_backup_timestamp(normalized, Some(t1)).unwrap();
        assert_eq!(t2, t1 + Duration::MILLISECOND);
        let earlier = normalized - Duration::MINUTE;
        let t3 = next_backup_timestamp(earlier, Some(t2)).unwrap();
        assert_eq!(t3, t2 + Duration::MILLISECOND);
        let later = t3 + Duration::SECOND;
        assert_eq!(next_backup_timestamp(later, Some(t3)).unwrap(), later);

        // Lexicographical sort matches chronological order across legacy and ISO-8601 names.
        let legacy = "00000000001798579800-123456789-0000-ffffffff.kdbx";
        let iso1 = format_backup_filename(t1, "ffffffff");
        let iso2 = format_backup_filename(t2, "00000000");
        assert!(legacy < iso1.as_str());
        assert!(iso1 < iso2);

        // End-to-end monotonic stepping against an existing future backup while ignoring
        // a directory whose name looks like an ISO backup.
        let dir = TempDir::new().unwrap();
        let store = Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        let vault = vname("clock.kdbx");
        let v1 = sample_kdbx(b"clock-v1");
        let mut cur = Cursor::new(&v1);
        let PutOutcome::Committed(s1) = store.put_vault(&vault, None, blen(&v1), &mut cur).unwrap()
        else {
            panic!("expected committed");
        };
        let bak_dir = dir.path().join(BACKUPS_DIR_NAME).join("clock.kdbx.d");
        std::fs::create_dir_all(bak_dir.join("2099-12-31_23-59-59.000Z_ffffffff.kdbx")).unwrap();
        std::fs::write(
            bak_dir.join("2099-01-01_00-00-00.000Z_deadbeef.kdbx"),
            b"existing-future",
        )
        .unwrap();

        let v2 = sample_kdbx(b"clock-v2");
        let mut cur = Cursor::new(&v2);
        let PutOutcome::Committed(_) = store
            .put_vault(&vault, s1.sha256(), blen(&v2), &mut cur)
            .unwrap()
        else {
            panic!("expected committed");
        };
        let expected_stepped = format!(
            "2099-01-01_00-00-00.001Z_{}.kdbx",
            &s1.sha256().unwrap().to_hex_string()[..8]
        );
        assert!(
            bak_dir.join(&expected_stepped).is_file(),
            "expected monotonically stepped backup {expected_stepped}"
        );
    }

    #[test]
    fn managed_backup_name_validation_rejects_malformed_names() {
        let valid_iso = "2026-12-29_21-30-15.482Z_a1b2c3d4.kdbx";
        let parsed = parse_iso_backup_timestamp(valid_iso).unwrap();
        assert_eq!(parsed.year(), 2026);
        assert_eq!(parsed.month(), Month::December);
        assert_eq!(parsed.day(), 29);
        assert_eq!(parsed.hour(), 21);
        assert_eq!(parsed.minute(), 30);
        assert_eq!(parsed.second(), 15);
        assert_eq!(parsed.millisecond(), 482);
        assert!(is_managed_backup_name(valid_iso));
        assert!(is_managed_backup_name(
            "1970-01-01_00-00-00.000Z_01234567.kdbx"
        ));
        assert!(is_managed_backup_name(
            "00000000001766700000-123456789-0000-deadbeef.kdbx"
        ));

        for bad in [
            "manual.kdbx",
            // Bad suffix / length
            "2026-12-29_21-30-15.482Z_a1b2c3d4.KDBX",
            "2026-12-29_21-30-15.482Z_a1b2c3d4.kdbx.bak",
            // Bad separators (every single fixed separator position)
            "2026_12-29_21-30-15.482Z_a1b2c3d4.kdbx",
            "2026-12_29_21-30-15.482Z_a1b2c3d4.kdbx",
            "2026-12-29T21-30-15.482Z_a1b2c3d4.kdbx",
            "2026-12-29_21:30-15.482Z_a1b2c3d4.kdbx",
            "2026-12-29_21-30:15.482Z_a1b2c3d4.kdbx",
            "2026-12-29_21-30-15-482Z_a1b2c3d4.kdbx",
            "2026-12-29_21-30-15.482z_a1b2c3d4.kdbx",
            "2026-12-29_21-30-15.482Z-a1b2c3d4.kdbx",
            // Bad hex / non-digit / pre-1970 / impossible calendar date or time
            "2026-12-29_21-30-15.482Z_A1B2C3D4.kdbx",
            "2026-12-29_21-30-15.482Z_a1b2c3dg.kdbx",
            "+026-12-29_21-30-15.482Z_a1b2c3d4.kdbx",
            "1969-12-31_23-59-59.999Z_a1b2c3d4.kdbx",
            "2026-02-30_21-30-15.482Z_a1b2c3d4.kdbx",
            "2026-13-01_21-30-15.482Z_a1b2c3d4.kdbx",
            "2026-12-29_24-00-00.000Z_a1b2c3d4.kdbx",
            "2026-12-29_21-60-00.000Z_a1b2c3d4.kdbx",
            "2026-12-29_21-30-60.000Z_a1b2c3d4.kdbx",
            // Malformed legacy names
            "00000000001766700000_123456789-0000-deadbeef.kdbx",
            "00000000001766700000-123456789_0000-deadbeef.kdbx",
            "00000000001766700000-123456789-0000_deadbeef.kdbx",
            "00000000001766700000-123456789-0000-DEADBEEF.kdbx",
            "00000000001766700000-123456789-0000-deadbeef.KDBX",
            "0000000000176670000a-123456789-0000-deadbeef.kdbx",
            "00000000001766700000-12345678a-0000-deadbeef.kdbx",
            "00000000001766700000-123456789-000a-deadbeef.kdbx",
        ] {
            assert!(!is_managed_backup_name(bad), "expected rejection for {bad}");
        }
    }

    #[test]
    fn exact_bounds_zero_backups_and_multichunk_streaming() {
        let dir = TempDir::new().unwrap();
        let max_bytes: u64 = 131_072; // 128 KiB (> 64 KiB chunk size)
        let store = Storage::open(dir.path(), 0, BodyBytes::new(max_bytes).unwrap()).unwrap();
        let vault = vname("bounds.kdbx");

        // Exact MIN_KDBX_BYTES (12 bytes) succeeds for put and get.
        let min_vault = sample_kdbx(b"");
        assert_eq!(u64::try_from(min_vault.len()).unwrap(), MIN_KDBX_BYTES);
        let mut cur = Cursor::new(&min_vault);
        let PutOutcome::Committed(s_min) = store
            .put_vault(&vault, None, blen(&min_vault), &mut cur)
            .unwrap()
        else {
            panic!("expected committed");
        };
        let snap_min = store.open_for_get(&vault).unwrap();
        assert_eq!(snap_min.body_bytes.get(), MIN_KDBX_BYTES);

        // Exact max_vault_bytes (> 64 KiB, multi-chunk) succeeds and creates zero backups when keep_backups == 0.
        let max_payload = vec![0x5Au8; usize::try_from(max_bytes - MIN_KDBX_BYTES).unwrap()];
        let max_vault = sample_kdbx(&max_payload);
        assert_eq!(u64::try_from(max_vault.len()).unwrap(), max_bytes);
        let mut cur = Cursor::new(&max_vault);
        let PutOutcome::Committed(s_max) = store
            .put_vault(&vault, s_min.sha256(), blen(&max_vault), &mut cur)
            .unwrap()
        else {
            panic!("expected committed");
        };
        assert_eq!(s_max.size(), max_bytes);
        assert!(
            !dir.path()
                .join(BACKUPS_DIR_NAME)
                .join("bounds.kdbx.d")
                .exists()
        );
        let mut snap_max = store.open_for_get(&vault).unwrap();
        assert_eq!(snap_max.body_bytes.get(), max_bytes);
        let mut read_back = Vec::new();
        snap_max.file.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, max_vault);

        // Stored file smaller than MIN_KDBX_BYTES (11 bytes) rejected by open_for_get.
        std::fs::write(dir.path().join("tiny.kdbx"), [0u8; 11]).unwrap();
        assert!(matches!(
            store.open_for_get(&vname("tiny.kdbx")),
            Err(StorageError::InvalidKdbx)
        ));

        // Stored file >= 12 bytes with invalid KDBX magic rejected by open_for_get.
        std::fs::write(dir.path().join("corrupt.kdbx"), [0xFFu8; 32]).unwrap();
        assert!(matches!(
            store.open_for_get(&vname("corrupt.kdbx")),
            Err(StorageError::InvalidKdbx)
        ));

        // Stored file larger than max_vault_bytes rejected by open_for_get.
        std::fs::write(
            dir.path().join("huge.kdbx"),
            vec![0u8; usize::try_from(max_bytes + 1).unwrap()],
        )
        .unwrap();
        assert!(matches!(
            store.open_for_get(&vname("huge.kdbx")),
            Err(StorageError::TooLarge)
        ));
    }

    #[test]
    fn copy_backup_atomic_noreplace_disarm_display_and_insecure_dir() {
        let dir = TempDir::new().unwrap();
        // Pre-create permissive .backups (0755) and lockfile (0644) and verify Storage::open tightens them.
        let pre_backups = dir.path().join(BACKUPS_DIR_NAME);
        std::fs::create_dir(&pre_backups).unwrap();
        std::fs::set_permissions(&pre_backups, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pre_lock = dir.path().join(LOCK_FILE_NAME);
        std::fs::write(&pre_lock, b"").unwrap();
        std::fs::set_permissions(&pre_lock, std::fs::Permissions::from_mode(0o644)).unwrap();

        let store = Storage::open(dir.path(), 2, BodyBytes::new(1024).unwrap()).unwrap();
        assert_eq!(
            std::fs::metadata(&pre_backups)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&pre_lock).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Group-writable or world-writable data_dir is rejected at startup.
        let insecure = TempDir::new().unwrap();
        std::fs::set_permissions(insecure.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            Storage::open(insecure.path(), 2, BodyBytes::new(1024).unwrap()),
            Err(StorageError::InsecurePermissions)
        ));

        // Direct test of TempFileGuard::disarm preserving the file on drop.
        let (mut guard, mut file) = TempFileGuard::create(&store.dir_fd, ".tmp-disarm").unwrap();
        let temp_name = guard.name.clone();
        file.write_all(b"keep-me").unwrap();
        guard.disarm();
        drop(guard);
        assert!(dir.path().join(&temp_name).exists());
        std::fs::remove_file(dir.path().join(&temp_name)).unwrap();

        // Direct test of copy_backup_atomic fallback (multi-chunk > 64 KiB + NOREPLACE + mismatch errors).
        let src_path = dir.path().join("src.kdbx");
        let src_bytes = sample_kdbx(&vec![0x7Cu8; 70_000]);
        std::fs::write(&src_path, &src_bytes).unwrap();
        let mut src_file = File::open(&src_path).unwrap();
        copy_backup_atomic(
            &store.backups_dir_fd,
            "copied.kdbx",
            &mut src_file,
            u64::try_from(src_bytes.len()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join(BACKUPS_DIR_NAME).join("copied.kdbx")).unwrap(),
            src_bytes
        );

        // Attempting to copy over an existing backup returns AlreadyExists and preserves original.
        let collision = copy_backup_atomic(
            &store.backups_dir_fd,
            "copied.kdbx",
            &mut src_file,
            u64::try_from(src_bytes.len()).unwrap(),
        );
        assert!(matches!(collision, Err(CopyBackupError::AlreadyExists)));
        assert_eq!(
            std::fs::read(dir.path().join(BACKUPS_DIR_NAME).join("copied.kdbx")).unwrap(),
            src_bytes
        );

        let wrong_too_large = copy_backup_atomic(
            &store.backups_dir_fd,
            "bad.kdbx",
            &mut src_file,
            u64::try_from(src_bytes.len() + 5).unwrap(),
        );
        assert!(matches!(
            wrong_too_large,
            Err(CopyBackupError::Other(StorageError::Io(_)))
        ));
        assert!(!dir.path().join(BACKUPS_DIR_NAME).join("bad.kdbx").exists());

        let wrong_too_small =
            copy_backup_atomic(&store.backups_dir_fd, "bad2.kdbx", &mut src_file, 100);
        assert!(matches!(
            wrong_too_small,
            Err(CopyBackupError::Other(StorageError::Io(_)))
        ));
        assert!(!dir.path().join(BACKUPS_DIR_NAME).join("bad2.kdbx").exists());

        // map_open_err maps LOOP and NOTDIR to SymlinkOrSpecialFile, others to Io.
        assert!(matches!(
            map_open_err(Errno::LOOP),
            StorageError::SymlinkOrSpecialFile
        ));
        assert!(matches!(
            map_open_err(Errno::NOTDIR),
            StorageError::SymlinkOrSpecialFile
        ));
        assert!(matches!(map_open_err(Errno::ACCESS), StorageError::Io(_)));

        // StorageError::Display produces non-empty messages for every variant.
        for err in [
            StorageError::NotFound,
            StorageError::TooLarge,
            StorageError::InvalidKdbx,
            StorageError::TruncatedBody,
            StorageError::StreamIo(io::Error::other("stream")),
            StorageError::SymlinkOrSpecialFile,
            StorageError::InsecurePermissions,
            StorageError::Io(io::Error::other("io")),
        ] {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn rejects_symlinks_and_drains_invalid_kdbx_without_disk_writes() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let target = outside.path().join("secret.kdbx");
        std::fs::write(&target, sample_kdbx(b"outside")).unwrap();
        symlink(&target, dir.path().join("linked.kdbx")).unwrap();

        let store = Storage::open(dir.path(), 5, BodyBytes::new(200_000).unwrap()).unwrap();
        let linked = vname("linked.kdbx");
        assert!(matches!(
            store.stat_vault(&linked),
            Err(StorageError::SymlinkOrSpecialFile)
        ));
        assert!(matches!(
            store.open_for_get(&linked),
            Err(StorageError::SymlinkOrSpecialFile)
        ));

        let clean = vname("clean.kdbx");
        // Truncated header (< 12 bytes received) fails with TruncatedBody.
        let tiny_partial = [0x03u8; 5];
        let mut cur = Cursor::new(&tiny_partial);
        assert!(matches!(
            store.put_vault(&clean, None, BodyBytes::new(20).unwrap(), &mut cur),
            Err(StorageError::TruncatedBody)
        ));

        // Truncated post-header body cleans up temp files.
        let partial = sample_kdbx(b"short");
        let mut cur = Cursor::new(&partial);
        assert!(matches!(
            store.put_vault(
                &clean,
                None,
                BodyBytes::new(u64::try_from(partial.len() + 10).unwrap()).unwrap(),
                &mut cur,
            ),
            Err(StorageError::TruncatedBody)
        ));

        // Multi-chunk invalid KDBX payload drains exact body_bytes and returns InvalidKdbx.
        let mut not_kdbx = vec![b'X'; 70_000];
        not_kdbx.extend_from_slice(b"TRAILER");
        let mut cur = Cursor::new(&not_kdbx);
        assert!(matches!(
            store.put_vault(&clean, None, BodyBytes::new(70_000).unwrap(), &mut cur),
            Err(StorageError::InvalidKdbx)
        ));
        let mut trailer = Vec::new();
        cur.read_to_end(&mut trailer).unwrap();
        assert_eq!(trailer, b"TRAILER");

        // Truncated invalid KDBX payload returns TruncatedBody (stream desync).
        let short_bad = vec![b'X'; 20];
        let mut cur = Cursor::new(&short_bad);
        assert!(matches!(
            store.put_vault(&clean, None, BodyBytes::new(100).unwrap(), &mut cur),
            Err(StorageError::TruncatedBody)
        ));

        // Oversized upload rejected before streaming.
        let oversized = sample_kdbx(&vec![0xAA; 200_100]);
        let mut cur = Cursor::new(&oversized);
        assert!(matches!(
            store.put_vault(&clean, None, blen(&oversized), &mut cur),
            Err(StorageError::TooLarge)
        ));

        // Verify zero leftover .tmp-* files in data_dir.
        let tmp_leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .collect();
        assert!(tmp_leftovers.is_empty());
    }

    #[test]
    fn failed_rename_removes_newly_archived_backup_and_preserves_older_history() {
        let dir = TempDir::new().unwrap();
        let store = Storage::open(dir.path(), 3, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        let vault = vname("rollback.kdbx");

        // Commit v1, then v2 so one genuine historical backup (v1) exists.
        let v1 = sample_kdbx(b"history-v1");
        let mut cur = Cursor::new(&v1);
        let PutOutcome::Committed(s1) = store.put_vault(&vault, None, blen(&v1), &mut cur).unwrap()
        else {
            panic!("expected v1 committed");
        };
        let v2 = sample_kdbx(b"history-v2");
        let mut cur = Cursor::new(&v2);
        let PutOutcome::Committed(s2) = store
            .put_vault(&vault, s1.sha256(), blen(&v2), &mut cur)
            .unwrap()
        else {
            panic!("expected v2 committed");
        };

        let bak_dir = dir.path().join(BACKUPS_DIR_NAME).join("rollback.kdbx.d");
        let backups_before: Vec<_> = std::fs::read_dir(&bak_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(backups_before.len(), 1);

        // Archive a backup of v2, then simulate a pre-rename failure (missing temp file -> ENOENT).
        let (mut current_file, current_size, _) =
            store.open_vault_readonly(&vault).unwrap().unwrap();
        let archived = store
            .archive_backup(
                &vault,
                &mut current_file,
                current_size,
                s2.sha256().unwrap(),
            )
            .unwrap();
        assert!(bak_dir.join(&archived.name).is_file());

        let (mut tmp_guard, tmp_file) = TempFileGuard::create(&store.dir_fd, ".tmp").unwrap();
        std::fs::remove_file(dir.path().join(&tmp_guard.name)).unwrap();

        let err = store.commit_synced_temp_file(
            &mut tmp_guard,
            &tmp_file,
            &vault,
            VaultHash::from_bytes([0xAB; 32]),
            Some(&archived),
        );
        assert!(matches!(err, Err(StorageError::Io(_))));

        // Newly created backup link must have been unlinked; original v1 backup remains intact.
        assert!(
            !bak_dir.join(&archived.name).exists(),
            "backup link created before a failed rename must be removed"
        );
        let backups_after: Vec<_> = std::fs::read_dir(&bak_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(backups_after, backups_before);
    }

    #[test]
    fn startup_sweeps_unlocked_stale_temp_files_without_touching_live_uploads_or_vaults() {
        // Validate strict temp-file matcher first.
        assert!(is_managed_temp_name(".tmp-123-0.part"));
        assert!(is_managed_temp_name(".tmp-999999-42.part"));
        for bad in [
            "vault.kdbx",
            LOCK_FILE_NAME,
            BACKUPS_DIR_NAME,
            ".tmp-.part",
            ".tmp-123.part",
            ".tmp-123-.part",
            ".tmp--0.part",
            ".tmp-abc-0.part",
            ".tmp-123-def.part",
            ".tmp-123-0.part.extra",
            ".other-123-0.part",
            "tmp-123-0.part",
        ] {
            assert!(
                !is_managed_temp_name(bad),
                "expected rejection for non-managed temp name: {bad}"
            );
        }

        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_secret = outside.path().join("do-not-touch.txt");
        std::fs::write(&outside_secret, b"keep-outside").unwrap();

        let store = Storage::open(dir.path(), 2, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        let vault = vname("live.kdbx");
        let v1 = sample_kdbx(b"vault-v1");
        let mut cur = Cursor::new(&v1);
        store.put_vault(&vault, None, blen(&v1), &mut cur).unwrap();

        // Seed stale unlocked temp files (as left behind after SIGTERM/SIGKILL).
        let stale_a = dir.path().join(".tmp-42424-0.part");
        let stale_b = dir.path().join(".tmp-99999-7.part");
        std::fs::write(&stale_a, b"stale-partial-a").unwrap();
        std::fs::write(&stale_b, b"stale-partial-b").unwrap();

        // Seed a symlink, a directory, and an unrelated dotfile whose names resemble temp files.
        let sym_tmp = dir.path().join(".tmp-55555-0.part");
        symlink(&outside_secret, &sym_tmp).unwrap();
        let dir_tmp = dir.path().join(".tmp-66666-0.part");
        std::fs::create_dir(&dir_tmp).unwrap();
        let other_dot = dir.path().join(".keep-me.part");
        std::fs::write(&other_dot, b"keep-dot").unwrap();

        // Create an active locked temp file (simulating a concurrent upload in progress).
        let (mut active_guard, active_file) = TempFileGuard::create(&store.dir_fd, ".tmp").unwrap();
        let active_path = dir.path().join(&active_guard.name);
        assert!(active_path.is_file());

        // Opening a second Storage session sweeps stale unlocked temp files only.
        let _store2 = Storage::open(dir.path(), 2, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        assert!(!stale_a.exists(), "stale temp file A should be swept");
        assert!(!stale_b.exists(), "stale temp file B should be swept");
        assert!(
            active_path.is_file(),
            "live flock-held upload temp file must not be swept"
        );
        assert!(dir.path().join("live.kdbx").is_file());
        assert!(dir.path().join(BACKUPS_DIR_NAME).is_dir());
        assert!(dir.path().join(LOCK_FILE_NAME).is_file());
        assert!(other_dot.is_file());
        assert!(
            dir_tmp.is_dir(),
            "directory with temp name must not be unlinked"
        );
        assert!(sym_tmp.symlink_metadata().is_ok());
        assert_eq!(std::fs::read(&outside_secret).unwrap(), b"keep-outside");

        // Simulate SIGTERM killing the uploader (disarm guard so Drop skips unlink, close File
        // so the kernel releases its flock), then confirm the next startup sweeps it.
        active_guard.disarm();
        drop(active_guard);
        drop(active_file);
        assert!(active_path.is_file());

        let _store3 = Storage::open(dir.path(), 2, BodyBytes::new(1024 * 1024).unwrap()).unwrap();
        assert!(
            !active_path.exists(),
            "abandoned temp file must be swept once its flock is released"
        );
    }
}
