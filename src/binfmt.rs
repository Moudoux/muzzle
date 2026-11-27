//! binfmt_misc register lines and the entry files under /proc/sys/fs/binfmt_misc.

use std::path::{Path, PathBuf};

use crate::elf::{self, Header};
use crate::{Ctx, Result, bail};

pub const DIR: &str = "/proc/sys/fs/binfmt_misc";
pub const HANDLER: &str = "/usr/lib/muzzle/muzzle-handler";
pub const PREFIX: &str = "muzzle-";
/// T: argv untouched, binary as AT_EXECFD. F: the kernel opens the handler at registration,
/// so it also runs inside containers and other mount namespaces.
pub const FLAGS: &str = "TF";

pub fn entry_name(profile: &str) -> String {
    format!("{PREFIX}{profile}")
}

/// `:muzzle-<name>:M:0:<magic>::<handler>:TF`. Every magic byte is written as `\xNN`, so
/// `:` and `\` in the header can't break the line.
pub fn register_line(profile: &str, header: &Header, handler: &Path) -> Result<String> {
    crate::profile::check_name(profile)?;
    let h = handler.to_str().unwrap_or("");
    if !handler.is_absolute() || h.contains([':', '\n', '\\']) || h.is_empty() {
        bail!("handler path {handler:?} can't go in a register line");
    }
    let magic: String = header.iter().map(|b| format!("\\x{b:02x}")).collect();
    Ok(format!(":{}:M:0:{magic}::{h}:{FLAGS}", entry_name(profile)))
}

/// A live entry, as `/proc/sys/fs/binfmt_misc/<name>` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub enabled: bool,
    pub interpreter: PathBuf,
    /// Flag letters as the kernel prints them (`T` shows as `OFT`).
    pub flags: String,
    pub offset: u64,
    pub magic: Vec<u8>,
    pub mask: Option<Vec<u8>>,
}

impl Entry {
    pub fn has_flag(&self, f: char) -> bool {
        self.flags.contains(f)
    }

    /// True when this entry is exactly what `register_line` would register.
    pub fn matches(&self, header: &Header, handler: &Path) -> bool {
        self.enabled
            && self.interpreter == handler
            && self.has_flag('T')
            && self.has_flag('F')
            && self.offset == 0
            && self.magic == header
            && self
                .mask
                .as_ref()
                .is_none_or(|m| m.iter().all(|b| *b == 0xff))
    }
}

pub fn parse_entry(text: &str) -> Result<Entry> {
    let mut e = Entry {
        enabled: false,
        interpreter: PathBuf::new(),
        flags: String::new(),
        offset: 0,
        magic: Vec::new(),
        mask: None,
    };
    let mut saw_magic = false;
    for line in text.lines() {
        if line == "enabled" {
            e.enabled = true;
        } else if line == "disabled" {
            e.enabled = false;
        } else if let Some(v) = line.strip_prefix("interpreter ") {
            e.interpreter = v.into();
        } else if let Some(v) = line.strip_prefix("flags:") {
            e.flags = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("offset ") {
            e.offset = v
                .trim()
                .parse()
                .map_err(|_| crate::Error(format!("bad offset {v:?}")))?;
        } else if let Some(v) = line.strip_prefix("magic ") {
            e.magic =
                elf::unhex(v.trim()).ok_or_else(|| crate::Error(format!("bad magic {v:?}")))?;
            saw_magic = true;
        } else if let Some(v) = line.strip_prefix("mask ") {
            e.mask =
                Some(elf::unhex(v.trim()).ok_or_else(|| crate::Error(format!("bad mask {v:?}")))?);
        }
    }
    if !saw_magic {
        bail!("not a magic entry");
    }
    Ok(e)
}

/// Status of the binfmt_misc instance at `dir`: `None` when it isn't mounted.
pub fn status(dir: &Path) -> Option<bool> {
    let s = std::fs::read_to_string(dir.join("status")).ok()?;
    Some(s.trim() == "enabled")
}

/// Names of the live `muzzle-*` entries.
pub fn muzzle_entries(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for e in std::fs::read_dir(dir).ctx(|| dir.display().to_string())? {
        let name = e
            .ctx(|| dir.display().to_string())?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.starts_with(PREFIX) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

pub fn read_entry(dir: &Path, name: &str) -> Result<Option<Entry>> {
    match std::fs::read_to_string(dir.join(name)) {
        Ok(t) => parse_entry(&t)
            .map(Some)
            .map_err(|e| crate::Error(format!("{name}: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("{}: {e}", dir.join(name).display()),
    }
}

/// Registers one line (with its trailing newline written in one `write`).
pub fn register(dir: &Path, line: &str) -> Result<()> {
    std::fs::write(dir.join("register"), format!("{line}\n"))
        .ctx(|| format!("registering through {}/register", dir.display()))
}

pub fn unregister(dir: &Path, name: &str) -> Result<()> {
    std::fs::write(dir.join(name), "-1").ctx(|| format!("unregistering {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_line_escapes_every_byte() {
        let mut h = [0u8; 64];
        h[0] = b':';
        h[1] = b'\\';
        h[2] = b'\n';
        let l = register_line("pnpm", &h, Path::new(HANDLER)).unwrap();
        assert!(
            l.starts_with(":muzzle-pnpm:M:0:\\x3a\\x5c\\x0a\\x00"),
            "{l}"
        );
        assert!(l.ends_with("::/usr/lib/muzzle/muzzle-handler:TF"));
        assert_eq!(l.matches("\\x").count(), 64);
        assert_eq!(l.matches(':').count(), 7);
        assert!(register_line("pnpm", &h, Path::new("/a:b")).is_err());
        assert!(register_line("Bad", &h, Path::new(HANDLER)).is_err());
    }

    #[test]
    fn parses_live_entry() {
        // As shown by 7.3.5 for a TF entry (from the spikes).
        let t = "enabled\ninterpreter /usr/lib/muzzle/muzzle-handler\nflags: OFT\noffset 0\n\
                 magic 7f454c4602010100000000000000000003003e000100000040d66f00000000004000000000000000789d4d030000000000000000400038000e0040002d002c00\n";
        let e = parse_entry(t).unwrap();
        assert!(e.enabled && e.has_flag('T') && e.has_flag('F'));
        assert_eq!(e.magic.len(), 64);
        let h: Header = e.magic.clone().try_into().unwrap();
        assert!(e.matches(&h, Path::new(HANDLER)));
        assert!(!e.matches(&h, Path::new("/other")));
        let mut other = h;
        other[63] ^= 1;
        assert!(!e.matches(&other, Path::new(HANDLER)));
        assert!(parse_entry("enabled\ninterpreter /x\nflags: \nextension .exe\n").is_err());
    }
}
