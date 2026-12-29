//! Linux `inotify` + `poll` + `eventfd` watcher for sub-second push notifications and heartbeats.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use keepasswm_core_sync_protocol::{VaultName, VaultStat};
use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll};
use rustix::fd::OwnedFd;
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::{Errno, read, write};

use crate::storage::Storage;

/// Buffer size for draining Linux `inotify` events in a single read.
const INOTIFY_READ_BUF_BYTES: usize = 4_096;

/// `eventfd(2)` flags for non-blocking, close-on-exec shutdown/wakeup signaling.
const EVENTFD_FLAGS: EventfdFlags = EventfdFlags::CLOEXEC.union(EventfdFlags::NONBLOCK);

/// `inotify_init1(2)` flags for non-blocking, close-on-exec event watching.
const INOTIFY_CREATE_FLAGS: CreateFlags = CreateFlags::NONBLOCK.union(CreateFlags::CLOEXEC);

/// `inotify_add_watch(2)` event mask capturing atomic renames, writes, and removals
/// while refusing symlinks and non-directories.
const INOTIFY_WATCH_MASK: WatchFlags = WatchFlags::MOVED_TO
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::ONLYDIR)
    .union(WatchFlags::DONT_FOLLOW);

/// Poll error/hangup flags that indicate a monitored fd can no longer be polled usefully.
const POLL_FATAL_FLAGS: PollFlags = PollFlags::ERR.union(PollFlags::HUP).union(PollFlags::NVAL);

/// `inotify` read flags indicating the watched directory descriptor was removed or unmounted.
const WATCH_REMOVED_FLAGS: ReadFlags = ReadFlags::IGNORED.union(ReadFlags::UNMOUNT);

/// Subscription tracking state for a single watched vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultSubscription {
    /// Last `VaultStat` delivered to the client (`None` while initial `subscribe` is in flight).
    pub last_reported: Option<VaultStat>,
    /// Monotonic generation incremented whenever the session thread or watcher updates state.
    ///
    /// Prevents a stale `stat_vault` read completed before a concurrent `handle_put` or
    /// re-`subscribe` from emitting a regressed `Changed` event or reverting `last_reported`.
    pub generation: u64,
    /// Set if an `inotify` event arrived while `last_reported` was `None` or a generation
    /// mismatch caused a stale `stat_vault` result to be discarded.
    pub dirty: bool,
}

/// Shared subscription map protected by a mutex.
///
/// Lock ordering invariant: `flock` -> `subscriptions` -> `stdout`.
pub type SubscriptionMap = BTreeMap<VaultName, VaultSubscription>;

/// Wakeup & shutdown control handle shared between session reader and watcher thread.
#[derive(Debug)]
pub struct WatchControl {
    shutdown: AtomicBool,
    wake_fd: OwnedFd,
}

impl WatchControl {
    /// Creates a new `eventfd`-backed wakeup controller.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if `eventfd(2)` fails.
    pub fn new() -> io::Result<Self> {
        let wake_fd = eventfd(0, EVENTFD_FLAGS)
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
        Ok(Self {
            shutdown: AtomicBool::new(false),
            wake_fd,
        })
    }

    /// Wakes the watcher thread promptly (for subscription changes or dirty checks).
    pub fn wake(&self) {
        let val = 1u64.to_ne_bytes();
        let _ = write(&self.wake_fd, &val);
    }

    /// Signals the watcher thread to terminate cleanly and wakes it immediately.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.wake();
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn drain_wake(&self) {
        let mut buf = [0u8; 8];
        while let Ok(_) | Err(Errno::INTR) = read(&self.wake_fd, &mut buf) {}
    }
}

/// Running background `inotify` watcher bound to one session.
pub struct VaultWatcher {
    control: Arc<WatchControl>,
    handle: Option<JoinHandle<()>>,
}

impl VaultWatcher {
    /// Initializes and arms the Linux `inotify` watch on `storage.data_dir()` synchronously,
    /// then spawns the background watcher thread.
    ///
    /// `emit_changed` is invoked while holding the `subscriptions` mutex; it must follow
    /// the global lock order (`subscriptions` -> `stdout`) and return `Err` if stdout is closed.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if `inotify_init1`, `inotify_add_watch`, `eventfd`, or
    /// thread creation fails.
    pub fn spawn<FChanged, FHeartbeat>(
        storage: Arc<Storage>,
        subscriptions: Arc<Mutex<SubscriptionMap>>,
        heartbeat_interval: Duration,
        mut emit_changed: FChanged,
        mut emit_heartbeat: FHeartbeat,
    ) -> io::Result<Self>
    where
        FChanged: FnMut(&VaultName, VaultStat) -> io::Result<()> + Send + 'static,
        FHeartbeat: FnMut() -> io::Result<()> + Send + 'static,
    {
        let inotify_fd = inotify::init(INOTIFY_CREATE_FLAGS)
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;

        inotify::add_watch(&inotify_fd, storage.data_dir(), INOTIFY_WATCH_MASK)
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;

        let control = Arc::new(WatchControl::new()?);
        let thread_control = Arc::clone(&control);

        let handle = thread::Builder::new()
            .name("keepasswm-inotify".to_owned())
            .spawn(move || {
                watcher_loop(
                    &inotify_fd,
                    &thread_control,
                    &storage,
                    &subscriptions,
                    heartbeat_interval,
                    &mut emit_changed,
                    &mut emit_heartbeat,
                );
            })?;

        Ok(Self {
            control,
            handle: Some(handle),
        })
    }

    /// Returns a shared handle to wake the watcher after subscription updates.
    #[must_use]
    pub fn control(&self) -> Arc<WatchControl> {
        Arc::clone(&self.control)
    }
}

impl Drop for VaultWatcher {
    fn drop(&mut self) {
        self.control.request_shutdown();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn watcher_loop<FChanged, FHeartbeat>(
    inotify_fd: &OwnedFd,
    control: &WatchControl,
    storage: &Storage,
    subscriptions: &Mutex<SubscriptionMap>,
    heartbeat_interval: Duration,
    emit_changed: &mut FChanged,
    emit_heartbeat: &mut FHeartbeat,
) where
    FChanged: FnMut(&VaultName, VaultStat) -> io::Result<()>,
    FHeartbeat: FnMut() -> io::Result<()>,
{
    let mut read_buf = [MaybeUninit::<u8>::uninit(); INOTIFY_READ_BUF_BYTES];
    let mut next_heartbeat: Option<Instant> = None;

    loop {
        if control.is_shutdown() {
            break;
        }

        let has_subs = match subscriptions.lock() {
            Ok(guard) => !guard.is_empty(),
            Err(_) => break,
        };

        if has_subs {
            if next_heartbeat.is_none() {
                next_heartbeat = Instant::now().checked_add(heartbeat_interval);
            }
        } else {
            next_heartbeat = None;
        }

        let timeout = next_heartbeat.map(|deadline| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            duration_to_timespec(remaining)
        });

        let mut poll_fds = [
            PollFd::new(inotify_fd, PollFlags::IN),
            PollFd::new(&control.wake_fd, PollFlags::IN),
        ];

        match poll(&mut poll_fds, timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }

        if poll_fds
            .iter()
            .any(|pfd| pfd.revents().intersects(POLL_FATAL_FLAGS))
        {
            break;
        }

        if control.is_shutdown() {
            break;
        }

        control.drain_wake();

        let (changed_names, overflowed, watch_removed) =
            drain_inotify_events(inotify_fd, &mut read_buf);
        if watch_removed {
            break;
        }
        let to_check = collect_vaults_to_check(subscriptions, &changed_names, overflowed);

        for (vault_name, snapshot_gen) in to_check {
            if control.is_shutdown() {
                return;
            }
            let Ok(new_stat) = storage.stat_vault(&vault_name) else {
                continue;
            };
            match apply_stat_update(
                subscriptions,
                &vault_name,
                snapshot_gen,
                new_stat,
                emit_changed,
            ) {
                StatApplyOutcome::Emitted => {
                    next_heartbeat = Instant::now().checked_add(heartbeat_interval);
                }
                StatApplyOutcome::StaleRetry => {
                    control.wake();
                }
                StatApplyOutcome::Unchanged => {}
                StatApplyOutcome::Fatal => return,
            }
        }

        if let Some(deadline) = next_heartbeat
            && Instant::now() >= deadline
        {
            if control.is_shutdown() {
                return;
            }
            let still_subscribed = match subscriptions.lock() {
                Ok(guard) => !guard.is_empty(),
                Err(_) => return,
            };
            if still_subscribed {
                if emit_heartbeat().is_err() {
                    return;
                }
                next_heartbeat = Instant::now().checked_add(heartbeat_interval);
            } else {
                next_heartbeat = None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatApplyOutcome {
    Emitted,
    Unchanged,
    StaleRetry,
    Fatal,
}

/// Applies a freshly-statted `new_stat` only if the subscription's `generation` has not
/// advanced since the stat was scheduled.
///
/// If a concurrent `handle_put` or re-`subscribe` advanced `generation` while `stat_vault`
/// ran without holding `subscriptions`, the stale `new_stat` is discarded and `sub.dirty`
/// is marked so any newer concurrent filesystem update is re-statted on the next wakeup.
fn apply_stat_update<FChanged>(
    subscriptions: &Mutex<SubscriptionMap>,
    vault_name: &VaultName,
    snapshot_gen: u64,
    new_stat: VaultStat,
    emit_changed: &mut FChanged,
) -> StatApplyOutcome
where
    FChanged: FnMut(&VaultName, VaultStat) -> io::Result<()>,
{
    let Ok(mut guard) = subscriptions.lock() else {
        return StatApplyOutcome::Fatal;
    };
    let Some(sub) = guard.get_mut(vault_name) else {
        return StatApplyOutcome::Unchanged;
    };
    if sub.generation != snapshot_gen {
        sub.dirty = true;
        return StatApplyOutcome::StaleRetry;
    }
    if sub.last_reported.is_some() && sub.last_reported != Some(new_stat) {
        if emit_changed(vault_name, new_stat).is_err() {
            return StatApplyOutcome::Fatal;
        }
        sub.last_reported = Some(new_stat);
        sub.generation = sub.generation.saturating_add(1);
        return StatApplyOutcome::Emitted;
    }
    StatApplyOutcome::Unchanged
}

fn drain_inotify_events(
    inotify_fd: &OwnedFd,
    read_buf: &mut [MaybeUninit<u8>; INOTIFY_READ_BUF_BYTES],
) -> (BTreeSet<VaultName>, bool, bool) {
    let mut changed_names = BTreeSet::new();
    let mut overflowed = false;
    let mut watch_removed = false;
    let mut reader = inotify::Reader::new(inotify_fd, read_buf);

    loop {
        match reader.next() {
            Ok(event) => {
                let flags = event.events();
                if flags.intersects(WATCH_REMOVED_FLAGS) {
                    watch_removed = true;
                } else if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                    overflowed = true;
                } else if let Some(file_name) = event.file_name()
                    && let Ok(name) = file_name.to_str()
                    && let Ok(vault_name) = VaultName::parse(name)
                {
                    changed_names.insert(vault_name);
                }
            }
            Err(Errno::INTR) => {}
            Err(_) => break,
        }
    }

    (changed_names, overflowed, watch_removed)
}

fn collect_vaults_to_check(
    subscriptions: &Mutex<SubscriptionMap>,
    changed_names: &BTreeSet<VaultName>,
    overflowed: bool,
) -> Vec<(VaultName, u64)> {
    let Ok(mut guard) = subscriptions.lock() else {
        return Vec::new();
    };
    let mut to_check = BTreeMap::new();

    if overflowed {
        for (name, sub) in guard.iter_mut() {
            if sub.last_reported.is_some() {
                sub.dirty = false;
                to_check.insert(name.clone(), sub.generation);
            } else {
                sub.dirty = true;
            }
        }
    } else {
        for (name, sub) in guard.iter_mut() {
            if sub.dirty && sub.last_reported.is_some() {
                sub.dirty = false;
                to_check.insert(name.clone(), sub.generation);
            }
        }
        for name in changed_names {
            if let Some(sub) = guard.get_mut(name) {
                if sub.last_reported.is_some() {
                    to_check.insert(name.clone(), sub.generation);
                } else {
                    sub.dirty = true;
                }
            }
        }
    }

    to_check.into_iter().collect()
}

fn duration_to_timespec(duration: Duration) -> Timespec {
    let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
    let subsec_nanos = i64::from(duration.subsec_nanos());
    Timespec {
        tv_sec: seconds,
        tv_nsec: subsec_nanos,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::mpsc;

    use keepasswm_core_sync_protocol::{BodyBytes, VaultHash};
    use tempfile::TempDir;

    use super::*;
    use crate::storage::PutOutcome;

    fn sample_kdbx(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
        ];
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn delivers_subsecond_change_event_and_heartbeats() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());
        let vault = VaultName::parse("demo.kdbx").unwrap();
        let subs = Arc::new(Mutex::new(SubscriptionMap::new()));
        subs.lock().unwrap().insert(
            vault.clone(),
            VaultSubscription {
                last_reported: Some(VaultStat::Missing),
                generation: 1,
                dirty: false,
            },
        );

        let (tx_change, rx_change) = mpsc::channel();
        let (tx_hb, rx_hb) = mpsc::channel();

        let watcher = VaultWatcher::spawn(
            Arc::clone(&storage),
            Arc::clone(&subs),
            Duration::from_millis(120),
            move |name, stat| {
                let _ = tx_change.send((name.clone(), stat));
                Ok(())
            },
            move || {
                let _ = tx_hb.send(());
                Ok(())
            },
        )
        .unwrap();
        let control = watcher.control();

        let v1 = sample_kdbx(b"push-test");
        let start = Instant::now();
        let mut cur = Cursor::new(&v1);
        let PutOutcome::Committed(expected) = storage
            .put_vault(
                &vault,
                None,
                BodyBytes::new(u64::try_from(v1.len()).unwrap()).unwrap(),
                &mut cur,
            )
            .unwrap()
        else {
            panic!("expected committed");
        };

        let (vault_name, got_stat) = rx_change.recv_timeout(Duration::from_millis(500)).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(vault_name, vault);
        assert_eq!(got_stat, expected);
        assert!(
            elapsed < Duration::from_millis(500),
            "push took {elapsed:?}, expected < 500ms"
        );

        // Heartbeat arrives shortly after inactivity.
        rx_hb.recv_timeout(Duration::from_millis(500)).unwrap();

        drop(watcher);
        assert!(control.is_shutdown());
    }

    #[test]
    fn drop_requests_shutdown_and_drain_wake_clears_eventfd() {
        let dir = TempDir::new().unwrap();
        let storage =
            Arc::new(Storage::open(dir.path(), 5, BodyBytes::new(1024 * 1024).unwrap()).unwrap());
        let subs = Arc::new(Mutex::new(SubscriptionMap::new()));

        let watcher = VaultWatcher::spawn(
            storage,
            subs,
            Duration::from_secs(30),
            |_, _| Ok(()),
            || Ok(()),
        )
        .unwrap();
        let control = watcher.control();
        assert!(!control.is_shutdown());
        drop(watcher);
        assert!(control.is_shutdown());

        // drain_wake empties the eventfd so a zero-timeout poll reports 0 ready fds.
        let ctl = WatchControl::new().unwrap();
        ctl.wake();
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut fds = [PollFd::new(&ctl.wake_fd, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&zero)).unwrap(), 1);
        ctl.drain_wake();
        let mut fds = [PollFd::new(&ctl.wake_fd, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&zero)).unwrap(), 0);
    }

    #[test]
    fn stale_generation_stat_does_not_regress_last_reported_or_emit_changed() {
        let vault = VaultName::parse("race.kdbx").unwrap();
        let old_stat = VaultStat::Present {
            sha256: VaultHash::from_bytes([0x11; 32]),
            size: 32,
            mtime: 100,
        };
        let new_stat = VaultStat::Present {
            sha256: VaultHash::from_bytes([0x22; 32]),
            size: 64,
            mtime: 200,
        };

        // Simulate: watcher snapshotted generation 1, then handle_put committed new_stat
        // advancing generation to 2 BEFORE watcher's stale stat_vault(old_stat) returned.
        let subs = Mutex::new(SubscriptionMap::from([(
            vault.clone(),
            VaultSubscription {
                last_reported: Some(new_stat),
                generation: 2,
                dirty: false,
            },
        )]));

        let mut emitted = false;
        let outcome = apply_stat_update(&subs, &vault, 1, old_stat, &mut |_, _| {
            emitted = true;
            Ok(())
        });

        assert_eq!(outcome, StatApplyOutcome::StaleRetry);
        assert!(!emitted, "stale stat must never emit a regressed Changed");
        let sub = subs.lock().unwrap().get(&vault).copied().unwrap();
        assert_eq!(sub.last_reported, Some(new_stat));
        assert!(sub.dirty);
        assert_eq!(sub.generation, 2);

        // Matching generation with a genuinely newer stat emits and advances generation.
        let newer_stat = VaultStat::Present {
            sha256: VaultHash::from_bytes([0x33; 32]),
            size: 96,
            mtime: 300,
        };
        let outcome = apply_stat_update(&subs, &vault, 2, newer_stat, &mut |_, _| {
            emitted = true;
            Ok(())
        });
        assert_eq!(outcome, StatApplyOutcome::Emitted);
        assert!(emitted);
        let sub = subs.lock().unwrap().get(&vault).copied().unwrap();
        assert_eq!(sub.last_reported, Some(newer_stat));
        assert_eq!(sub.generation, 3);
    }

    #[test]
    fn drain_inotify_collect_and_timespec_helpers() {
        let dir = TempDir::new().unwrap();
        let inotify_fd = inotify::init(INOTIFY_CREATE_FLAGS).unwrap();
        let wd = inotify::add_watch(&inotify_fd, dir.path(), INOTIFY_WATCH_MASK).unwrap();

        // Create a valid vault file and verify exact name without overflow or watch removal.
        std::fs::write(dir.path().join("alpha.kdbx"), sample_kdbx(b"a")).unwrap();
        let mut buf = [MaybeUninit::<u8>::uninit(); INOTIFY_READ_BUF_BYTES];
        let (names, overflowed, watch_removed) = drain_inotify_events(&inotify_fd, &mut buf);
        assert!(!overflowed);
        assert!(!watch_removed);
        assert_eq!(
            names,
            BTreeSet::from([VaultName::parse("alpha.kdbx").unwrap()])
        );

        // Removing the watch emits IN_IGNORED, which sets watch_removed = true.
        inotify::remove_watch(&inotify_fd, wd).unwrap();
        let (_names, _overflowed, removed) = drain_inotify_events(&inotify_fd, &mut buf);
        assert!(removed);

        // collect_vaults_to_check respects dirty vs pending vs clean subscriptions and snapshots generation.
        let alpha = VaultName::parse("alpha.kdbx").unwrap();
        let beta = VaultName::parse("beta.kdbx").unwrap();
        let gamma = VaultName::parse("gamma.kdbx").unwrap();
        let subs = Mutex::new(SubscriptionMap::from([
            (
                alpha.clone(),
                VaultSubscription {
                    last_reported: Some(VaultStat::Missing),
                    generation: 7,
                    dirty: true,
                },
            ),
            (
                beta.clone(),
                VaultSubscription {
                    last_reported: None,
                    generation: 1,
                    dirty: false,
                },
            ),
            (
                gamma.clone(),
                VaultSubscription {
                    last_reported: Some(VaultStat::Missing),
                    generation: 3,
                    dirty: false,
                },
            ),
        ]));
        let changed = BTreeSet::from([beta.clone()]);
        let to_check = collect_vaults_to_check(&subs, &changed, false);
        assert_eq!(to_check, vec![(alpha, 7)]);
        assert!(subs.lock().unwrap().get(&beta).unwrap().dirty);
        assert!(!subs.lock().unwrap().get(&gamma).unwrap().dirty);

        // duration_to_timespec preserves seconds and nanoseconds accurately.
        let ts = duration_to_timespec(Duration::new(5, 123_456_789));
        assert_eq!(ts.tv_sec, 5);
        assert_eq!(ts.tv_nsec, 123_456_789);
    }
}
