//! Just enough ELF: the 64-byte header binfmt_misc matches on, PT_INTERP, and sanity checks.
//!
//! Only 64-bit little-endian ELF is supported (the crate targets x86-64).

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use crate::{Ctx, Result, bail};

/// Bytes matched by the binfmt_misc entry: the whole ELF64 file header.
pub const HEADER_LEN: usize = 64;
pub type Header = [u8; HEADER_LEN];

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_INTERP: u32 = 3;

/// Reads the first 64 bytes with `pread`, so the file offset (AT_EXECFD's) is untouched.
pub fn read_header(file: &File) -> std::io::Result<Header> {
    let mut h = [0u8; HEADER_LEN];
    file.read_exact_at(&mut h, 0)?;
    Ok(h)
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn u16_at(h: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([h[off], h[off + 1]])
}
fn u32_at(h: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(h[off..off + 4].try_into().unwrap())
}
fn u64_at(h: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(h[off..off + 8].try_into().unwrap())
}

/// True when the header starts an ELF64 little-endian file.
pub fn is_elf64le(h: &[u8]) -> bool {
    h.len() >= HEADER_LEN && h[..4] == *b"\x7fELF" && h[4] == 2 && h[5] == 1
}

/// The smallest size a well-formed file with this header can have: its section header
/// table ends there. Used to skip most files when scanning for header collisions.
pub fn min_size(h: &Header) -> u64 {
    let shoff = u64_at(h, 0x28);
    let shentsize = u16_at(h, 0x3a) as u64;
    let shnum = u16_at(h, 0x3c) as u64;
    shoff.saturating_add(shentsize.saturating_mul(shnum))
}

#[derive(Debug, Clone)]
pub struct Elf {
    pub header: Header,
    /// The PT_INTERP path (the dynamic loader), if any.
    pub interp: Option<PathBuf>,
}

/// Checks the file is an ELF64 LE executable (ET_EXEC or ET_DYN) and reads PT_INTERP.
pub fn parse(file: &File) -> Result<Elf> {
    let header = read_header(file).ctx(|| "reading the ELF header")?;
    if !is_elf64le(&header) {
        bail!("not an ELF64 little-endian file");
    }
    let e_type = u16_at(&header, 0x10);
    if e_type != ET_EXEC && e_type != ET_DYN {
        bail!("not an ELF executable (e_type {e_type})");
    }
    let phoff = u64_at(&header, 0x20);
    let phentsize = u16_at(&header, 0x36) as usize;
    let phnum = u16_at(&header, 0x38) as usize;
    if phentsize < 0x38 || phnum > 4096 {
        bail!("malformed ELF program headers");
    }
    let mut ph = vec![0u8; phentsize * phnum];
    file.read_exact_at(&mut ph, phoff)
        .ctx(|| "reading the ELF program headers")?;
    let mut interp = None;
    for p in ph.chunks_exact(phentsize) {
        if u32_at(p, 0) != PT_INTERP {
            continue;
        }
        let (off, len) = (u64_at(p, 0x08), u64_at(p, 0x20));
        if len == 0 || len > 4096 {
            bail!("malformed PT_INTERP");
        }
        let mut buf = vec![0u8; len as usize];
        file.read_exact_at(&mut buf, off)
            .ctx(|| "reading PT_INTERP")?;
        while buf.last() == Some(&0) {
            buf.pop();
        }
        use std::os::unix::ffi::OsStringExt;
        interp = Some(PathBuf::from(std::ffi::OsString::from_vec(buf)));
        break;
    }
    Ok(Elf { header, interp })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let b = [0x7f, 0x45, 0x00, 0xff];
        assert_eq!(hex(&b), "7f4500ff");
        assert_eq!(unhex("7f4500ff").unwrap(), b);
        assert!(unhex("7f4").is_none());
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn parses_own_test_binary() {
        // The test binary itself is a static ELF64 (crt-static): no PT_INTERP.
        let exe = std::env::current_exe().unwrap();
        let elf = parse(&File::open(exe).unwrap()).unwrap();
        assert!(is_elf64le(&elf.header));
    }

    #[test]
    fn parses_dynamic_binary_interp() {
        let Ok(f) = File::open("/usr/bin/true") else {
            return;
        };
        let elf = parse(&f).unwrap();
        let interp = elf.interp.expect("/usr/bin/true is dynamic");
        assert!(interp.to_string_lossy().contains("ld-linux"), "{interp:?}");
        assert!(min_size(&elf.header) <= f.metadata().unwrap().len());
    }

    #[test]
    fn rejects_scripts() {
        let mut t = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        t.write_all(&[b'#'; 128]).unwrap();
        assert!(parse(t.as_file()).is_err());
    }
}
