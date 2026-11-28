//! muzzle: force chosen binaries to always run inside a bubblewrap sandbox.
//!
//! The kernel's binfmt_misc matches a protected binary by its 64-byte ELF header and runs
//! `muzzle-handler` instead (flags `TF`: argv untouched, binary on AT_EXECFD). The handler
//! looks the header up in `compiled.json`, builds a bwrap command line from the compiled
//! profile, hides binfmt_misc in a private user namespace (so the sandboxed binary doesn't
//! loop back into the handler) and execs bwrap.
//!
//! The modules here are shared by the handler and the CLI. The handler uses only `audit`, `elf`,
//! `compiled`, `sandbox` and `ns`, so none of them may depend on anyhow, clap or toml.

pub mod audit;
pub mod binfmt;
pub mod compiled;
pub mod elf;
pub mod ns;
pub mod profile;
pub mod sandbox;

use std::fmt;

/// Error type for the shared modules: a message meant for the user, already in context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// `bail!("...")` returns an [`Error`] from the current function.
#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => { return Err($crate::Error(format!($($t)*))) };
}

/// Adds context to an `io::Result`: `.ctx(|| format!("reading {p}"))`.
pub trait Ctx<T> {
    fn ctx<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T>;
}

impl<T> Ctx<T> for std::io::Result<T> {
    fn ctx<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T> {
        self.map_err(|e| Error(format!("{}: {e}", what().into())))
    }
}
