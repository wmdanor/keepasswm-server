//! `keepasswm-server` — zero-knowledge SSH `ForceCommand` sync server for `KeePassWM`.

#![forbid(unsafe_code)]

pub mod cli;
pub mod session;
pub mod storage;
pub mod watcher;
