//! Howdah core: pure Rust, no PHP types.
pub mod behavior;
pub mod body_gate;
pub mod boundary;
pub mod charset;
pub mod config;
pub mod correlate;
pub mod exceptions;
pub mod fcgi_smuggle;
pub mod ffi;
pub mod input;
pub mod inspect;
pub mod jsonscan;
pub mod limits;
pub mod log;
pub mod multipart;
pub mod oom;
pub mod rules;
pub mod sinks;
pub mod sqllex;

pub use config::{Config, ConfigError, LoadOutcome, LogConfig, LogDestination, Mode, OnInvalidConfig, SyslogFacility};
pub use limits::{Limits, RuleId, Severity};
