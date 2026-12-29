//! Command-line configuration for `keepasswm-server`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::RangedU64ValueParser;
use clap::{Arg, Command, value_parser};
use keepasswm_core_sync_protocol::{BodyBytes, MAX_VAULT_BYTES, MIN_KDBX_BYTES};

/// Default number of immutable encrypted backups retained per vault.
pub const DEFAULT_KEEP_BACKUPS: usize = 50;

/// Maximum configurable backup retention count.
pub const MAX_KEEP_BACKUPS: usize = 10_000;

/// Default maximum accepted vault upload size (64 MiB).
pub const DEFAULT_MAX_VAULT_BYTES: u64 = MAX_VAULT_BYTES;

/// Default interval between unsolicited `heartbeat` events on subscribed sessions.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 30;

/// Minimum allowed heartbeat interval in seconds.
pub const MIN_HEARTBEAT_SECS: u64 = 1;

/// Maximum allowed heartbeat interval in seconds (1 hour).
pub const MAX_HEARTBEAT_SECS: u64 = 3_600;

/// Validated runtime configuration parsed from CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Directory storing `.kdbx` vaults, lock file, and `.backups/`.
    pub data_dir: PathBuf,
    /// Number of previous encrypted versions kept per vault (`0` disables backups).
    pub keep_backups: usize,
    /// Maximum vault upload size accepted in bytes (`MIN_KDBX_BYTES..=MAX_VAULT_BYTES`).
    pub max_vault_bytes: BodyBytes,
    /// Heartbeat period for subscribed sessions.
    pub heartbeat_interval: Duration,
}

impl Config {
    /// Parses CLI arguments from the process environment (`std::env::args_os`).
    ///
    /// # Errors
    ///
    /// Returns a [`clap::Error`] if arguments are invalid, `--help` is requested,
    /// or `--version` is requested.
    pub fn parse_env() -> Result<Self, clap::Error> {
        Self::parse_from(std::env::args_os())
    }

    /// Parses CLI arguments from an arbitrary iterator (for deterministic testing).
    ///
    /// # Errors
    ///
    /// Returns a [`clap::Error`] when required arguments are missing or values
    /// are outside allowed bounds.
    pub fn parse_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let matches = build_command().try_get_matches_from(args)?;

        let data_dir = matches
            .get_one::<PathBuf>("data-dir")
            .cloned()
            .ok_or_else(|| {
                build_command().error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "--data-dir is required",
                )
            })?;

        let keep_backups = matches
            .get_one::<usize>("keep-backups")
            .copied()
            .unwrap_or(DEFAULT_KEEP_BACKUPS);

        let max_vault_raw = matches
            .get_one::<u64>("max-vault-bytes")
            .copied()
            .unwrap_or(DEFAULT_MAX_VAULT_BYTES);
        let max_vault_bytes = BodyBytes::new(max_vault_raw).map_err(|_| {
            build_command().error(
                clap::error::ErrorKind::ValueValidation,
                "--max-vault-bytes outside protocol bounds",
            )
        })?;

        let heartbeat_secs = matches
            .get_one::<u64>("heartbeat-secs")
            .copied()
            .unwrap_or(DEFAULT_HEARTBEAT_SECS);

        Ok(Self {
            data_dir,
            keep_backups,
            max_vault_bytes,
            heartbeat_interval: Duration::from_secs(heartbeat_secs),
        })
    }
}

/// Formats the version string reported by `--version`, appending a build commit
/// SHA in parentheses when `build_sha` is present and non-empty after trimming.
#[must_use]
pub fn format_version(pkg_version: &str, build_sha: Option<&str>) -> String {
    match build_sha.map(str::trim).filter(|sha| !sha.is_empty()) {
        Some(sha) => format!("{pkg_version} ({sha})"),
        None => pkg_version.to_owned(),
    }
}

fn build_command() -> Command {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let version = VERSION
        .get_or_init(|| {
            format_version(
                env!("CARGO_PKG_VERSION"),
                option_env!("KEEPASSWM_BUILD_SHA"),
            )
        })
        .as_str();

    Command::new("keepasswm-server")
        .version(version)
        .about("Zero-knowledge SSH ForceCommand sync server for KeePassWM")
        .arg(
            Arg::new("data-dir")
                .long("data-dir")
                .value_name("PATH")
                .required(true)
                .value_parser(value_parser!(PathBuf))
                .help("Existing directory storing encrypted .kdbx vaults and .backups/"),
        )
        .arg(
            Arg::new("keep-backups")
                .long("keep-backups")
                .value_name("N")
                .default_value("50")
                .value_parser(
                    RangedU64ValueParser::<usize>::new()
                        .range(0..=u64::try_from(MAX_KEEP_BACKUPS).unwrap_or(10_000)),
                )
                .help("Number of immutable encrypted backups kept per vault (0 disables)"),
        )
        .arg(
            Arg::new("max-vault-bytes")
                .long("max-vault-bytes")
                .value_name("N")
                .default_value("67108864")
                .value_parser(value_parser!(u64).range(MIN_KDBX_BYTES..=MAX_VAULT_BYTES))
                .help("Maximum accepted .kdbx upload size in bytes"),
        )
        .arg(
            Arg::new("heartbeat-secs")
                .long("heartbeat-secs")
                .value_name("N")
                .default_value("30")
                .value_parser(value_parser!(u64).range(MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS))
                .help("Interval in seconds between heartbeat events on subscribed sessions"),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_applied() {
        let cfg = Config::parse_from(["keepasswm-server", "--data-dir", "/tmp/vaults"]).unwrap();
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/vaults"));
        assert_eq!(cfg.keep_backups, DEFAULT_KEEP_BACKUPS);
        assert_eq!(cfg.max_vault_bytes, BodyBytes::MAX);
        assert_eq!(
            cfg.heartbeat_interval,
            Duration::from_secs(DEFAULT_HEARTBEAT_SECS)
        );
    }

    #[test]
    fn custom_valid_options_parse() {
        let cfg = Config::parse_from([
            "keepasswm-server",
            "--data-dir",
            "/var/lib/keepasswm-server",
            "--keep-backups",
            "0",
            "--max-vault-bytes",
            "1048576",
            "--heartbeat-secs",
            "5",
        ])
        .unwrap();
        assert_eq!(cfg.keep_backups, 0);
        assert_eq!(cfg.max_vault_bytes.get(), 1_048_576);
        assert_eq!(cfg.heartbeat_interval, Duration::from_secs(5));
    }

    #[test]
    fn rejects_missing_data_dir() {
        let err = Config::parse_from(["keepasswm-server"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn rejects_zero_heartbeat() {
        let err = Config::parse_from([
            "keepasswm-server",
            "--data-dir",
            "/tmp",
            "--heartbeat-secs",
            "0",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn rejects_undersized_and_oversized_max_vault_bytes() {
        let err_small = Config::parse_from([
            "keepasswm-server",
            "--data-dir",
            "/tmp",
            "--max-vault-bytes",
            "4",
        ])
        .unwrap_err();
        assert_eq!(err_small.kind(), clap::error::ErrorKind::ValueValidation);

        let err_large = Config::parse_from([
            "keepasswm-server",
            "--data-dir",
            "/tmp",
            "--max-vault-bytes",
            "67108865",
        ])
        .unwrap_err();
        assert_eq!(err_large.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn format_version_handles_present_empty_and_missing_sha() {
        assert_eq!(format_version("0.1.0", None), "0.1.0");
        assert_eq!(format_version("0.1.0", Some("")), "0.1.0");
        assert_eq!(format_version("0.1.0", Some("   \t\n")), "0.1.0");
        assert_eq!(format_version("0.1.0", Some("5db1385")), "0.1.0 (5db1385)");
        assert_eq!(
            format_version("0.1.0", Some("  5db1385  ")),
            "0.1.0 (5db1385)"
        );
    }

    #[test]
    fn version_flag_renders_formatted_version() {
        let err = Config::parse_from(["keepasswm-server", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        let expected = format!(
            "keepasswm-server {}\n",
            format_version(
                env!("CARGO_PKG_VERSION"),
                option_env!("KEEPASSWM_BUILD_SHA")
            )
        );
        assert_eq!(err.to_string(), expected);
    }
}
