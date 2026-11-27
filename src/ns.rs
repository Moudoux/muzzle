//! User namespaces: the loop guard and the "am I on the host?" test.
//!
//! binfmt_misc looks entries up from the current user namespace upwards, stopping at the
//! first one that has an instance mounted. Mounting an empty instance in a private user
//! namespace therefore hides every entry from that namespace and its children, including
//! bwrap's sandbox, so the protected binary runs natively there instead of looping back
//! into the handler. The instance belongs to the userns, not to the mount.

use std::ffi::{CStr, CString, OsString};
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;

/// `PROC_USER_INIT_INO`: the inode of the initial user namespace.
pub const PROC_USER_INIT_INO: u64 = 4026531837;

pub fn userns_ino() -> io::Result<u64> {
    Ok(std::fs::metadata("/proc/self/ns/user")?.ino())
}

/// Which step of [`enter_private_binfmt`] failed.
#[derive(Debug)]
pub struct NsError {
    pub step: &'static str,
    pub err: io::Error,
}

impl std::fmt::Display for NsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.err)
    }
}

fn step<T>(step: &'static str, r: io::Result<T>) -> Result<T, NsError> {
    r.map_err(|err| NsError { step, err })
}

fn cvt(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, map our own uid/gid 1:1, deny setgroups, and
/// mount an empty binfmt_misc on /proc/sys/fs/binfmt_misc. After this, nothing this process
/// or its children exec goes through any binfmt_misc entry.
pub fn enter_private_binfmt() -> Result<(), NsError> {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    enter_private_binfmt_as(uid, gid)
}

/// [`enter_private_binfmt`], mapping our uid/gid to `inner_uid`/`inner_gid` inside. `doctor`'s
/// probe maps itself to root: the instance's `register` file belongs to uid 0, and writing
/// it needs that uid mapped.
pub fn enter_private_binfmt_as(inner_uid: u32, inner_gid: u32) -> Result<(), NsError> {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    step(
        "unshare(CLONE_NEWUSER|CLONE_NEWNS)",
        cvt(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) }),
    )?;
    step(
        "writing /proc/self/setgroups",
        std::fs::write("/proc/self/setgroups", "deny"),
    )?;
    step(
        "writing /proc/self/uid_map",
        std::fs::write("/proc/self/uid_map", format!("{inner_uid} {uid} 1")),
    )?;
    step(
        "writing /proc/self/gid_map",
        std::fs::write("/proc/self/gid_map", format!("{inner_gid} {gid} 1")),
    )?;
    step(
        "mounting an empty binfmt_misc",
        cvt(unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/proc/sys/fs/binfmt_misc".as_ptr(),
                c"binfmt_misc".as_ptr(),
                0,
                std::ptr::null(),
            )
        }),
    )
}

pub fn cstring(s: impl Into<OsString>) -> io::Result<CString> {
    CString::new(s.into().into_vec()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// `execv(path, argv)` with the environment as it is. Returns only on failure.
///
/// Used instead of `Command::exec`, which would reset SIGPIPE to the default; callers that
/// don't install Rust's runtime (the handler) can then pass signal dispositions through.
pub fn execv(path: &CStr, argv: &[CString]) -> io::Error {
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execv(path.as_ptr(), ptrs.as_ptr()) };
    io::Error::last_os_error()
}
