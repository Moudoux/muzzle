//! muzzle-handler: run by the kernel (binfmt_misc, flags TF) instead of a protected binary.
//!
//! argv is the caller's, untouched (T). The binary arrives open on AT_EXECFD. The handler:
//!
//! 1. checks it was started by binfmt_misc in T mode;
//! 2. reads the 64-byte header from the fd and looks it up in compiled.json;
//! 3. outside the host's user namespace (a container, another sandbox) applies the
//!    profile's `in_container` policy (by default it runs the binary natively);
//! 4. otherwise builds the bwrap argv, hides binfmt_misc in a private user namespace (the
//!    loop guard) and execs bwrap, which runs `/proc/self/fd/N` with the original argv[0].
//!
//! Any error exits 126 with `muzzle: <reason>`: the binary never runs unsandboxed, apart
//! from the pass-through path.
//!
//! `no_main`: Rust's runtime would set SIGPIPE to ignored, and that would leak into the
//! binary. Without it the caller's signal dispositions pass through unchanged.

#![no_main]

use std::convert::Infallible;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::unix::io::FromRawFd;
use std::path::Path;

use muzzle::compiled::{self, InContainer, Profile};
use muzzle::{Ctx, Error, Result, bail, elf, ns, sandbox};

/// AT_FLAGS bit set by binfmt_misc for an entry with the T flag.
const AT_FLAGS_TRANSPARENT: u64 = 0x2;

#[unsafe(no_mangle)]
pub extern "C" fn main(_argc: libc::c_int, _argv: *const *const libc::c_char) -> libc::c_int {
    let Err(e) = run();
    eprintln!("muzzle: {e}");
    126
}

fn auxval(kind: libc::c_ulong) -> Option<u64> {
    unsafe {
        *libc::__errno_location() = 0;
        let v = libc::getauxval(kind);
        (v != 0 || *libc::__errno_location() != libc::ENOENT).then_some(v)
    }
}

fn run() -> Result<Infallible> {
    let flags = auxval(libc::AT_FLAGS).unwrap_or(0);
    let Some(fd) = auxval(libc::AT_EXECFD) else {
        bail!("muzzle-handler is started by the kernel through binfmt_misc, not directly");
    };
    if flags & AT_FLAGS_TRANSPARENT == 0 {
        bail!("the binfmt_misc entry lacks the T flag; run `sudo muzzle apply`");
    }
    let fd = i32::try_from(fd).map_err(|_| Error("bad AT_EXECFD".into()))?;
    // Never closed: the fd is the binary, and must survive into bwrap and the sandbox.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    let argv: Vec<OsString> = std::env::args_os().collect();
    let fd_path = format!("/proc/self/fd/{fd}");

    let header = elf::read_header(&file).ctx(|| "reading the binary from AT_EXECFD")?;
    let userns = ns::userns_ino().ctx(|| "/proc/self/ns/user")?;
    let path = Path::new(compiled::PATH);

    // A file that exists but can't be trusted always fails closed.
    let Some(c) = compiled::load(path)? else {
        if userns == ns::PROC_USER_INIT_INO {
            bail!("{} is missing; run `sudo muzzle apply`", path.display());
        }
        // A container with no muzzle state of its own: the host's entry leaked in (F).
        return passthrough(&file, &fd_path, &argv);
    };
    let on_host = userns == c.host_userns;
    let Some(profile) = c.lookup(&header) else {
        if !on_host {
            return passthrough(&file, &fd_path, &argv);
        }
        bail!(
            "no profile matches this binary (header sha {}…); run `sudo muzzle apply`",
            &elf::hex(&header)[..16]
        );
    };
    if !on_host {
        match profile.in_container {
            InContainer::Passthrough => return passthrough(&file, &fd_path, &argv),
            InContainer::Deny => bail!(
                "{} is not allowed to run inside a container or another sandbox (profile {})",
                profile.binary.display(),
                profile.name
            ),
            InContainer::Sandbox => {}
        }
    }
    sandboxed(profile, &fd_path, &argv)
}

fn to_cstrings(args: impl IntoIterator<Item = OsString>) -> Result<Vec<CString>> {
    args.into_iter()
        .map(|a| ns::cstring(a).ctx(|| "argument contains a NUL byte"))
        .collect()
}

fn sandboxed(p: &Profile, fd_path: &str, argv: &[OsString]) -> Result<Infallible> {
    let ctx = sandbox::current(p)?;
    sandbox::create_dirs(p, &ctx)?;
    let argv0 = argv
        .first()
        .cloned()
        .unwrap_or_else(|| p.binary.clone().into());
    let mut args = vec![OsString::from(sandbox::BWRAP)];
    args.extend(sandbox::bwrap_args(p, &ctx)?);
    args.extend(["--argv0".into(), argv0, "--".into(), fd_path.into()]);
    args.extend(argv.iter().skip(1).cloned());
    let args = to_cstrings(args)?;
    ns::enter_private_binfmt().map_err(|e| Error(format!("loop guard: {e}")))?;
    let err = ns::execv(&args[0], &args);
    bail!("exec {}: {err}", sandbox::BWRAP)
}

/// Runs the binary natively, still behind the loop guard. Where the container forbids user
/// namespaces (Docker's default seccomp returns EPERM), the binary's own ELF loader runs it
/// instead: ld.so isn't matched by any entry, so there is no loop.
fn passthrough(file: &File, fd_path: &str, argv: &[OsString]) -> Result<Infallible> {
    let argv0 = argv.first().cloned().unwrap_or_else(|| fd_path.into());
    match ns::enter_private_binfmt() {
        Ok(()) => {
            let mut a = vec![argv0];
            a.extend(argv.iter().skip(1).cloned());
            let a = to_cstrings(a)?;
            let path = ns::cstring(fd_path).ctx(|| "fd path")?;
            let err = ns::execv(&path, &a);
            bail!("exec {fd_path}: {err}")
        }
        Err(guard) => {
            let elf = elf::parse(file)?;
            let Some(interp) = elf.interp else {
                bail!(
                    "can't pass through here ({guard}), and the binary has no ELF loader to run it with"
                );
            };
            let mut a: Vec<OsString> = vec![
                interp.clone().into(),
                "--argv0".into(),
                argv0,
                fd_path.into(),
            ];
            a.extend(argv.iter().skip(1).cloned());
            let a = to_cstrings(a)?;
            let err = ns::execv(&ns::cstring(interp.clone()).ctx(|| "loader path")?, &a);
            bail!("exec {}: {err} (after {guard})", interp.display())
        }
    }
}
