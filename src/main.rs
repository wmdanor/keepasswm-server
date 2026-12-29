//! Binary entry point for `keepasswm-server`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufWriter};
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::sync::Arc;

use keepasswm_server::cli::Config;
use keepasswm_server::session::run_session;
use keepasswm_server::storage::Storage;

fn main() -> ExitCode {
    let config = match Config::parse_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            let _ = err.print();
            return if err.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    let storage = match Storage::open(
        &config.data_dir,
        config.keep_backups,
        config.max_vault_bytes,
    ) {
        Ok(store) => Arc::new(store),
        Err(err) => {
            eprintln!("keepasswm-server: startup error: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Clone stdout fd into a standard File wrapped in a 64 KiB BufWriter so binary
    // Protobuf frames and .kdbx payloads bypass std::io::Stdout's 1 KiB LineWriter scanning.
    let stdout_fd = match io::stdout().as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("keepasswm-server: stdout error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let output = BufWriter::with_capacity(65_536, File::from(stdout_fd));

    if let Err(err) = run_session(&storage, config.heartbeat_interval, io::stdin(), output) {
        eprintln!("keepasswm-server: session error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
