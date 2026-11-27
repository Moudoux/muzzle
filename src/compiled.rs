//! `/var/lib/muzzle/compiled.json`: the contract between `muzzle apply` and the handler.
//!
//! `apply` validates the TOML profiles and writes this file. The handler reads only this file,
//! so it needs no TOML parser and doesn't validate at exec time. Paths keep their `$VAR`
//! templates, because `$HOME` and `$PROJECT` are only known at exec time; `apply` has already
//! checked that every template parses and names only known variables.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Ctx, Error, Result, bail};

pub const PATH: &str = "/var/lib/muzzle/compiled.json";
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compiled {
    pub version: u32,
    /// Inode of the user namespace `apply` ran in (the initial one, 4026531837, on a real
    /// system). The handler sandboxes only in this namespace; elsewhere it applies the
    /// profile's `in_container` policy.
    pub host_userns: u64,
    /// The handler file that the live entries pin (F flag). When the file on disk changes
    /// (a package upgrade), `apply` re-registers so the kernel opens the new one.
    pub handler: FileId,
    /// Lowercase hex of the 64-byte header → profile.
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
}

impl FileId {
    pub fn of(path: &Path) -> std::io::Result<FileId> {
        let m = std::fs::metadata(path)?;
        Ok(FileId {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_ns: m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectMode {
    /// The git repository's top level (nearest `.git` going up), else the cwd.
    #[default]
    Git,
    /// Always the cwd.
    Cwd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InContainer {
    /// Run the binary natively (it is already under the container's own limits).
    #[default]
    Passthrough,
    /// Sandbox it anyway (fails where the container forbids user namespaces).
    Sandbox,
    /// Refuse to run it.
    Deny,
}

/// A validated profile. Field meanings match the TOML (see `profile.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub binary: PathBuf,
    pub project: ProjectMode,
    pub network: bool,
    pub git_readonly: bool,
    pub in_container: InContainer,
    pub home_bind: Vec<String>,
    pub home_ro_bind_try: Vec<String>,
    pub home_create: Vec<String>,
    /// Names under /etc, bound read-only if present.
    pub etc: Vec<String>,
    /// Absolute paths, bound read-only if present.
    pub system_ro_bind_try: Vec<PathBuf>,
    pub env_pass: Vec<String>,
    pub env_set: BTreeMap<String, String>,
}

impl Compiled {
    pub fn lookup(&self, header: &[u8]) -> Option<&Profile> {
        self.profiles.get(&crate::elf::hex(header))
    }
}

/// Reads compiled.json, failing unless it and its directory are root-owned and not
/// group/other-writable (a writable file would let anyone change what the handler runs).
/// `Ok(None)` means the file doesn't exist.
pub fn load(path: &Path) -> Result<Option<Compiled>> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("{}: {e}", path.display()),
    };
    check_secure(&f, path)?;
    let dm = std::fs::metadata(dir).ctx(|| dir.display().to_string())?;
    if dm.uid() != 0 || dm.mode() & 0o022 != 0 {
        bail!(
            "{} must be owned by root and not group/other-writable",
            dir.display()
        );
    }
    let mut text = String::new();
    f.read_to_string(&mut text)
        .ctx(|| path.display().to_string())?;
    let c: Compiled =
        serde_json::from_str(&text).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    if c.version != VERSION {
        bail!(
            "{}: version {} (this muzzle reads {VERSION}); run muzzle apply",
            path.display(),
            c.version
        );
    }
    Ok(Some(c))
}

fn check_secure(f: &File, path: &Path) -> Result<()> {
    let m = f.metadata().ctx(|| path.display().to_string())?;
    if !m.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if m.uid() != 0 || m.mode() & 0o022 != 0 {
        bail!(
            "{} must be owned by root and not group/other-writable",
            path.display()
        );
    }
    Ok(())
}

// ---- templates -------------------------------------------------------------------------

/// Variables a template may use.
pub const VARS: &[&str] = &[
    "HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "PROJECT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part<'a> {
    Lit(&'a str),
    Var(&'a str),
}

/// Splits `"$XDG_DATA_HOME/pnpm"` or `"${HOME}/x"` into literal and variable parts.
/// Unknown variable names and a `$` not followed by a name are errors.
pub fn parse_template(s: &str) -> Result<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        if i > 0 {
            parts.push(Part::Lit(&rest[..i]));
        }
        let after = &rest[i + 1..];
        let (name, next) = if let Some(b) = after.strip_prefix('{') {
            let Some(end) = b.find('}') else {
                bail!("{s:?}: unclosed ${{")
            };
            (&b[..end], &b[end + 1..])
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        if name.is_empty() {
            bail!("{s:?}: `$` must be followed by a variable name");
        }
        if !VARS.contains(&name) {
            bail!(
                "{s:?}: unknown variable ${name} (known: {})",
                VARS.join(", ")
            );
        }
        parts.push(Part::Var(name));
        rest = next;
    }
    if !rest.is_empty() {
        parts.push(Part::Lit(rest));
    }
    Ok(parts)
}

/// Values for the template variables at exec time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vars {
    pub home: PathBuf,
    pub data: PathBuf,
    pub cache: PathBuf,
    pub config: PathBuf,
    pub project: PathBuf,
}

impl Vars {
    fn get(&self, name: &str) -> &Path {
        match name {
            "HOME" => &self.home,
            "XDG_DATA_HOME" => &self.data,
            "XDG_CACHE_HOME" => &self.cache,
            "XDG_CONFIG_HOME" => &self.config,
            "PROJECT" => &self.project,
            _ => unreachable!("parse_template rejects unknown names"),
        }
    }

    pub fn expand(&self, template: &str) -> Result<std::ffi::OsString> {
        use std::os::unix::ffi::OsStrExt;
        let mut out = Vec::new();
        for p in parse_template(template)? {
            match p {
                Part::Lit(l) => out.extend_from_slice(l.as_bytes()),
                Part::Var(v) => out.extend_from_slice(self.get(v).as_os_str().as_bytes()),
            }
        }
        use std::os::unix::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_vec(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates() {
        assert_eq!(
            parse_template("$XDG_DATA_HOME/pnpm/store").unwrap(),
            vec![Part::Var("XDG_DATA_HOME"), Part::Lit("/pnpm/store")]
        );
        assert_eq!(
            parse_template("a${HOME}b").unwrap(),
            vec![Part::Lit("a"), Part::Var("HOME"), Part::Lit("b")]
        );
        assert_eq!(parse_template("/plain").unwrap(), vec![Part::Lit("/plain")]);
        assert!(parse_template("$USER/x").is_err());
        assert!(parse_template("$/x").is_err());
        assert!(parse_template("${HOME").is_err());
    }

    #[test]
    fn expand() {
        let v = Vars {
            home: "/h".into(),
            data: "/h/.local/share".into(),
            cache: "/h/.cache".into(),
            config: "/h/.config".into(),
            project: "/h/p".into(),
        };
        assert_eq!(v.expand("$XDG_CACHE_HOME/pnpm").unwrap(), "/h/.cache/pnpm");
        assert_eq!(
            v.expand("${PROJECT}/node_modules").unwrap(),
            "/h/p/node_modules"
        );
    }

    #[test]
    fn load_rejects_insecure_file() {
        // Files a test creates are owned by the user, not root, so load must refuse them.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("compiled.json");
        assert_eq!(load(&p).unwrap(), None);
        std::fs::write(&p, "{}").unwrap();
        if unsafe { libc::geteuid() } != 0 {
            let e = load(&p).unwrap_err();
            assert!(e.0.contains("owned by root"), "{e}");
        }
    }
}
