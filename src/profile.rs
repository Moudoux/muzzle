//! Profiles: `/etc/muzzle/profiles/<name>.toml`, the source of truth.
//!
//! Omitted keys default to the mount set of the original `sandbox` script, so a profile can
//! be as short as `binary = "/usr/bin/foo"`. Unknown keys are an error.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::compiled::{self, InContainer, ProjectMode};
use crate::{Result, bail};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFile {
    /// The file whose header is registered.
    pub binary: PathBuf,
    #[serde(default)]
    pub project: ProjectMode,
    #[serde(default = "yes")]
    pub network: bool,
    /// Mount `<project>/.git` read-only: a hook planted there would run unsandboxed.
    #[serde(default = "yes")]
    pub git_readonly: bool,
    #[serde(default)]
    pub in_container: InContainer,
    /// Set by `muzzle add --force`: the binary belongs to a package that looks critical.
    #[serde(default)]
    pub allow_critical: bool,
    #[serde(default)]
    pub home: Home,
    #[serde(default)]
    pub system: System,
    #[serde(default)]
    pub env: Env,
}

fn yes() -> bool {
    true
}

/// `$HOME` is an empty tmpfs; only these come through. Every path must resolve strictly
/// under `$HOME` at exec time.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Home {
    pub bind: Vec<String>,
    pub ro_bind_try: Vec<String>,
    /// Created (`mkdir -p`) before the sandbox starts, so `bind` targets exist.
    pub create: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct System {
    /// Names under /etc to bind read-only if present.
    pub etc: Vec<String>,
    /// Absolute paths to bind read-only if present.
    pub ro_bind_try: Vec<PathBuf>,
}

impl Default for System {
    fn default() -> Self {
        System {
            etc: [
                "resolv.conf",
                "hosts",
                "nsswitch.conf",
                "passwd",
                "group",
                "localtime",
                "ssl",
                "ca-certificates",
            ]
            .map(String::from)
            .to_vec(),
            ro_bind_try: vec!["/run/systemd/resolve".into()],
        }
    }
}

/// The environment is cleared. `HOME` and `XDG_{DATA,CACHE,CONFIG}_HOME` are always set;
/// `PATH` defaults to `/usr/local/bin:/usr/bin` unless `set` overrides it. A `pass` entry is
/// a name, or a prefix ending in `*` (`CC_*`) that passes every variable starting with it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Env {
    pub pass: Vec<String>,
    pub set: BTreeMap<String, String>,
}

impl Default for Env {
    fn default() -> Self {
        Env {
            pass: [
                "TERM",
                "COLORTERM",
                "LANG",
                "LC_ALL",
                "NO_COLOR",
                "FORCE_COLOR",
            ]
            .map(String::from)
            .to_vec(),
            set: BTreeMap::new(),
        }
    }
}

pub const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin";
pub const ALWAYS_SET: &[&str] = &["HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"];

/// Whether the environment variable `name` matches an `env.pass` entry: equal to it, or,
/// for an entry `PREFIX*`, starting with `PREFIX`. Never matches the names muzzle sets.
pub fn pass_matches(entry: &str, name: &str) -> bool {
    if ALWAYS_SET.contains(&name) {
        return false;
    }
    match entry.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => entry == name,
    }
}

pub fn parse(text: &str) -> Result<ProfileFile> {
    toml::from_str(text).map_err(|e| crate::Error(e.to_string()))
}

/// Profile and entry names: `[a-z0-9][a-z0-9_-]*`, at most 48 characters (the entry is
/// `muzzle-<name>`, and binfmt_misc limits names to 64 bytes or so).
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !ok {
        bail!("invalid profile name {name:?}: use [a-z0-9][a-z0-9_-]*, at most 48 characters");
    }
    Ok(())
}

fn has_dotdot(p: &str) -> bool {
    Path::new(p).components().any(|c| c == Component::ParentDir)
}

fn check_env_name(n: &str) -> Result<()> {
    let ok = !n.is_empty()
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ok {
        bail!("invalid environment variable name {n:?}");
    }
    Ok(())
}

/// A `[home]` path: a template that names a variable or is absolute, with no `..`.
fn check_home_path(key: &str, t: &str) -> Result<()> {
    let parts =
        compiled::parse_template(t).map_err(|e| crate::Error(format!("home.{key}: {e}")))?;
    let starts_ok = match parts.first() {
        Some(compiled::Part::Var(_)) => true,
        Some(compiled::Part::Lit(l)) => l.starts_with('/'),
        None => false,
    };
    if !starts_ok {
        bail!("home.{key}: {t:?} must start with a variable such as $HOME, or be absolute");
    }
    if has_dotdot(t) {
        bail!("home.{key}: {t:?} must not contain `..`");
    }
    Ok(())
}

impl ProfileFile {
    /// Validates and resolves into the form the handler reads.
    pub fn compile(&self, name: &str) -> Result<compiled::Profile> {
        check_name(name)?;
        let b = &self.binary;
        if !b.is_absolute() || b.to_str().is_none_or(has_dotdot) {
            bail!("binary {b:?} must be an absolute path without `..`");
        }
        for (key, list) in [
            ("bind", &self.home.bind),
            ("ro_bind_try", &self.home.ro_bind_try),
            ("create", &self.home.create),
        ] {
            for t in list {
                check_home_path(key, t)?;
            }
        }
        for e in &self.system.etc {
            if e.is_empty() || e.starts_with('/') || has_dotdot(e) || e.contains('$') {
                bail!("system.etc: {e:?} must be a relative name under /etc, such as \"hosts\"");
            }
        }
        for p in &self.system.ro_bind_try {
            let s = p.to_string_lossy();
            if !p.is_absolute() || has_dotdot(&s) || s.contains('$') {
                bail!(
                    "system.ro_bind_try: {p:?} must be an absolute path without `..` or variables"
                );
            }
        }
        for n in &self.env.pass {
            if n == "*" {
                bail!(
                    "env.pass: a bare `*` would pass the whole environment; use a prefix such as \"CC_*\""
                );
            }
            check_env_name(n.strip_suffix('*').unwrap_or(n)).map_err(|e| {
                crate::Error(format!(
                    "env.pass: {e}; use a name or a prefix ending in `*`"
                ))
            })?;
            if ALWAYS_SET.contains(&n.as_str()) {
                bail!("env.pass: {n} is always set by muzzle");
            }
        }
        let mut set = BTreeMap::from([("PATH".to_string(), DEFAULT_PATH.to_string())]);
        for (k, v) in &self.env.set {
            check_env_name(k)?;
            if ALWAYS_SET.contains(&k.as_str()) {
                bail!("env.set: {k} is always set by muzzle");
            }
            compiled::parse_template(v).map_err(|e| crate::Error(format!("env.set.{k}: {e}")))?;
            set.insert(k.clone(), v.clone());
        }
        Ok(compiled::Profile {
            name: name.to_string(),
            binary: self.binary.clone(),
            project: self.project,
            network: self.network,
            git_readonly: self.git_readonly,
            in_container: self.in_container,
            home_bind: self.home.bind.clone(),
            home_ro_bind_try: self.home.ro_bind_try.clone(),
            home_create: self.home.create.clone(),
            etc: self.system.etc.clone(),
            system_ro_bind_try: self.system.ro_bind_try.clone(),
            env_pass: self.env.pass.clone(),
            env_set: set,
        })
    }
}

// ---- safety rails ----------------------------------------------------------------------

/// Refused even with `--force`: sandboxing these would break logins, the session or muzzle.
pub fn denied(binary: &Path) -> Option<&'static str> {
    let s = binary.to_string_lossy();
    if s.starts_with("/usr/lib/systemd/") || s.starts_with("/lib/systemd/") {
        return Some("systemd");
    }
    let base = binary.file_name()?.to_string_lossy();
    const EXACT: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "login",
        "su",
        "sudo",
        "doas",
        "pkexec",
        "bwrap",
        "env",
        "agetty",
        "sddm",
        "plasmashell",
    ];
    const PREFIX: &[&str] = &["systemd", "ld-linux", "muzzle", "dbus", "kwin"];
    if let Some(e) = EXACT.iter().find(|e| **e == base) {
        return Some(e);
    }
    PREFIX.iter().find(|p| base.starts_with(**p)).copied()
}

/// Packages whose files `add` and `apply` refuse without `--force` / `allow_critical`
/// (Arch and Debian names).
pub const CRITICAL_PACKAGES: &[&str] = &[
    "base",
    "glibc",
    "coreutils",
    "util-linux",
    "shadow",
    "systemd",
    "bash",
    "sudo",
    "pacman",
    "filesystem",
    "bubblewrap",
    // Debian and Ubuntu
    "libc6",
    "libc-bin",
    "passwd",
    "login",
    "base-files",
    "dpkg",
    "apt",
    "systemd-sysv",
];

#[cfg(test)]
mod tests {
    use super::*;

    const PNPM: &str = include_str!("../templates/pnpm.toml");

    #[test]
    fn pnpm_template_compiles() {
        let p = parse(PNPM).unwrap().compile("pnpm").unwrap();
        assert_eq!(p.binary, Path::new("/usr/bin/pnpm"));
        assert!(p.network && p.git_readonly);
        assert_eq!(p.in_container, InContainer::Passthrough);
        assert_eq!(p.env_set["PATH"], DEFAULT_PATH);
        assert!(p.etc.contains(&"resolv.conf".to_string()));
    }

    #[test]
    fn minimal_profile_gets_defaults() {
        let p = parse("binary = \"/usr/bin/foo\"")
            .unwrap()
            .compile("foo")
            .unwrap();
        assert_eq!(p.project, ProjectMode::Git);
        assert_eq!(
            p.system_ro_bind_try,
            vec![PathBuf::from("/run/systemd/resolve")]
        );
        assert_eq!(p.env_pass.len(), 6);
        assert!(p.home_bind.is_empty());
    }

    #[test]
    fn rejects_bad_profiles() {
        let bad = [
            "binary = \"/usr/bin/foo\"\nbogus = 1",
            "binary = \"foo\"",
            "binary = \"/usr/../bin/foo\"",
            "binary = \"/usr/bin/foo\"\n[home]\nbind = [\"$USER/x\"]",
            "binary = \"/usr/bin/foo\"\n[home]\nbind = [\"$HOME/../x\"]",
            "binary = \"/usr/bin/foo\"\n[home]\nbind = [\"relative\"]",
            "binary = \"/usr/bin/foo\"\n[system]\netc = [\"/etc/x\"]",
            "binary = \"/usr/bin/foo\"\n[system]\nro_bind_try = [\"$HOME\"]",
            "binary = \"/usr/bin/foo\"\n[env]\nset = { HOME = \"/x\" }",
            "binary = \"/usr/bin/foo\"\n[env]\npass = [\"A-B\"]",
            "binary = \"/usr/bin/foo\"\n[env]\npass = [\"*\"]",
            "binary = \"/usr/bin/foo\"\n[env]\npass = [\"C*_X\"]",
            "binary = \"/usr/bin/foo\"\n[env]\npass = [\"CC_**\"]",
            "binary = \"/usr/bin/foo\"\n[env]\npass = [\"HOME\"]",
            "binary = \"/usr/bin/foo\"\nin_container = \"maybe\"",
        ];
        for b in bad {
            assert!(
                parse(b).and_then(|p| p.compile("x")).is_err(),
                "accepted: {b}"
            );
        }
    }

    #[test]
    fn pass_patterns() {
        let p = parse("binary = \"/usr/bin/foo\"\n[env]\npass = [\"CC_*\", \"TERM\"]")
            .unwrap()
            .compile("x")
            .unwrap();
        assert_eq!(p.env_pass, ["CC_*", "TERM"]);
        assert!(pass_matches("CC_*", "CC_aarch64_unknown_linux_gnu"));
        assert!(pass_matches("CC_*", "CC_"));
        assert!(!pass_matches("CC_*", "CC"));
        assert!(!pass_matches("CC_*", "XCC_x"));
        assert!(pass_matches("TERM", "TERM"));
        assert!(!pass_matches("TERM", "TERMINFO"));
        assert!(!pass_matches("X*", "XDG_CACHE_HOME"));
        assert!(!pass_matches("H*", "HOME"));
    }

    #[test]
    fn names() {
        for ok in ["pnpm", "node-22", "a_b"] {
            check_name(ok).unwrap();
        }
        for bad in ["", "-x", "Pnpm", "a/b", "a:b", "a b", &"x".repeat(49)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn denylist() {
        for d in [
            "/usr/bin/bash",
            "/usr/bin/sh",
            "/usr/bin/sudo",
            "/usr/bin/systemd-run",
            "/usr/lib/systemd/systemd-journald",
            "/usr/lib/ld-linux-x86-64.so.2",
            "/usr/bin/bwrap",
            "/usr/bin/muzzle",
            "/usr/bin/env",
            "/usr/bin/dbus-daemon",
            "/usr/bin/kwin_wayland",
        ] {
            assert!(denied(Path::new(d)).is_some(), "{d}");
        }
        for ok in [
            "/usr/bin/pnpm",
            "/usr/bin/node",
            "/usr/bin/npm",
            "/opt/x/bashful",
        ] {
            assert!(denied(Path::new(ok)).is_none(), "{ok}");
        }
    }
}
