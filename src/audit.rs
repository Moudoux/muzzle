//! Audit log: one systemd journal entry per run of a protected binary.
//!
//! The entry goes to journald's native socket. journald adds the sender's uid, gid and pid
//! itself, from the kernel, and the system journal belongs to root, so a user can read their
//! own entries but can't change or delete them. They can add fake ones, though, since anyone
//! may write to the socket: real entries carry `_UID`, and `MUZZLE_*` fields are only as
//! trustworthy as the process that sent them.
//!
//! The command line is redacted ([`redact`]) before it is logged. journald also reads the
//! sender's `/proc/PID/cmdline` on its own (`_CMDLINE`), and with the T flag the handler's
//! command line is the caller's, so the entry is sent from a forked child that has first
//! blanked its own command line ([`scrub_cmdline`]).
//!
//! Logging never stops a run: without a journal socket (most containers) or on any error,
//! the entry is dropped.
//!
//! No path overrides: the caller controls the environment, and must not be able to send the
//! log elsewhere.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
pub const IDENTIFIER: &str = "muzzle";
/// What the blanked command line reads as.
pub const SCRUBBED_NAME: &[u8] = b"muzzle-audit";
pub const REDACTED: &[u8] = b"<redacted>";

/// Caps that keep an entry well under a datagram's size limit (the default socket send
/// buffer, about 208 KiB).
const MAX_ARGV: usize = 32 * 1024;
const MAX_MESSAGE: usize = 2 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Ran in the profile's sandbox.
    Sandboxed,
    /// Ran natively: in a container or another sandbox, by the profile's `in_container`.
    Passthrough,
    /// Didn't run (exit 126): a fail-closed error or `in_container = "deny"`.
    Refused,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Sandboxed => "sandboxed",
            Decision::Passthrough => "passthrough",
            Decision::Refused => "refused",
        }
    }

    /// syslog priority: info, notice, warning.
    fn priority(self) -> u8 {
        match self {
            Decision::Sandboxed => 6,
            Decision::Passthrough => 5,
            Decision::Refused => 4,
        }
    }
}

/// What is known about a run so far. The handler fills it in as it goes, so a refusal is
/// logged with whatever was known when it failed.
#[derive(Debug, Clone, Default)]
pub struct Event {
    /// `handler` or `run` (`muzzle run`).
    pub source: &'static str,
    pub profile: Option<String>,
    /// The file that was executed (from AT_EXECFD), which can be a copy of the profile's
    /// binary.
    pub binary: Option<PathBuf>,
    /// Whether this ran in the user namespace `apply` ran in.
    pub host: Option<bool>,
    pub project: Option<PathBuf>,
}

impl Event {
    /// Sends the entry. Never fails; see the module docs.
    pub fn log(&self, decision: Decision, argv: &[OsString], reason: Option<&str>) {
        let cwd = std::env::current_dir().ok();
        let entry = self.encode(decision, argv, cwd.as_deref(), reason);
        send_scrubbed(&entry);
    }

    /// The datagram, in journald's native format.
    pub fn encode(
        &self,
        decision: Decision,
        argv: &[OsString],
        cwd: Option<&Path>,
        reason: Option<&str>,
    ) -> Vec<u8> {
        let redacted = redact(argv);
        let mut cmd = crate::sandbox::shell_quote(&redacted).into_bytes();
        let truncated = cmd.len() > MAX_ARGV;
        cmd.truncate(MAX_ARGV);

        let mut msg = format!(
            "{} {}",
            decision.as_str(),
            self.profile.as_deref().unwrap_or("(no profile)")
        )
        .into_bytes();
        if let Some(c) = cwd {
            msg.extend_from_slice(b" in ");
            msg.extend_from_slice(c.as_os_str().as_bytes());
        }
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&cmd);
        if let Some(r) = reason {
            msg.extend_from_slice(b" (");
            msg.extend_from_slice(r.as_bytes());
            msg.push(b')');
        }
        msg.truncate(MAX_MESSAGE);

        let mut e = Vec::with_capacity(msg.len() + cmd.len() + 512);
        field(&mut e, "MESSAGE", &msg);
        field(&mut e, "PRIORITY", &[b'0' + decision.priority()]);
        field(&mut e, "SYSLOG_IDENTIFIER", IDENTIFIER.as_bytes());
        field(&mut e, "MUZZLE_DECISION", decision.as_str().as_bytes());
        field(&mut e, "MUZZLE_SOURCE", self.source.as_bytes());
        if let Some(p) = &self.profile {
            field(&mut e, "MUZZLE_PROFILE", p.as_bytes());
        }
        if let Some(b) = &self.binary {
            field(&mut e, "MUZZLE_BINARY", b.as_os_str().as_bytes());
        }
        if let Some(h) = self.host {
            field(&mut e, "MUZZLE_HOST", if h { b"1" } else { b"0" });
        }
        if let Some(c) = cwd {
            field(&mut e, "MUZZLE_CWD", c.as_os_str().as_bytes());
        }
        if let Some(p) = &self.project {
            field(&mut e, "MUZZLE_PROJECT", p.as_os_str().as_bytes());
        }
        field(&mut e, "MUZZLE_ARGC", argv.len().to_string().as_bytes());
        field(&mut e, "MUZZLE_ARGV", &cmd);
        if truncated {
            field(&mut e, "MUZZLE_ARGV_TRUNCATED", b"1");
        }
        if let Some(r) = reason {
            field(&mut e, "MUZZLE_REASON", r.as_bytes());
        }
        e
    }
}

/// One field. Values with a newline use the binary form (name, newline, little-endian u64
/// length, value); everything else is `NAME=value`.
fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    if value.contains(&b'\n') {
        out.push(b'\n');
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        out.push(b'=');
    }
    out.extend_from_slice(value);
    out.push(b'\n');
}

// ---- redaction -----------------------------------------------------------------------------

/// Redacts what looks like a secret in a command line:
///
/// - the value of a flag named like a secret (`--password=X`, `--otp X`, `--auth-token X`);
/// - `KEY=VALUE` where KEY is named like one (`//registry/:_authToken=X`);
/// - the value after `set KEY` (`pnpm config set //registry/:_authToken X`);
/// - credentials in URLs (`https://user:pass@host`, `https://TOKEN@host`);
/// - well-known token formats anywhere (`npm_…`, `ghp_…`, `github_pat_…`, `glpat-…`, …).
///
/// It's a heuristic: a secret in any other form is logged as it is.
pub fn redact(argv: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(argv.len());
    let mut hide_next = false;
    let mut prev: &[u8] = b"";
    for (i, a) in argv.iter().enumerate() {
        let b = a.as_bytes();
        let next_is_value = argv
            .get(i + 1)
            .is_some_and(|n| !n.as_bytes().starts_with(b"-"));
        let r: Vec<u8> = if std::mem::take(&mut hide_next) {
            REDACTED.to_vec()
        } else if i > 0 && b.starts_with(b"-") && b.len() > 1 {
            let flag = &b[b.iter().take_while(|&&c| c == b'-').count()..];
            match flag.iter().position(|&c| c == b'=') {
                Some(eq) if sensitive_key(&flag[..eq]) => with_value(b, b.len() - flag.len() + eq),
                Some(_) => scrub_inline(b),
                None => {
                    hide_next = sensitive_key(flag) && next_is_value;
                    scrub_inline(b)
                }
            }
        } else if let Some(eq) = b.iter().position(|&c| c == b'=')
            && i > 0
            && sensitive_key(&b[..eq])
        {
            with_value(b, eq)
        } else {
            hide_next = i > 0 && prev == b"set" && sensitive_key(b) && argv.len() > i + 1;
            scrub_inline(b)
        };
        prev = b;
        out.push(OsString::from_vec(r));
    }
    out
}

/// `b[..=eq]` followed by `<redacted>`.
fn with_value(b: &[u8], eq: usize) -> Vec<u8> {
    let mut r = b[..=eq].to_vec();
    r.extend_from_slice(REDACTED);
    r
}

/// Whether a flag or key name looks like it holds a secret.
fn sensitive_key(key: &[u8]) -> bool {
    let k = key.to_ascii_lowercase();
    const SUB: &[&[u8]] = &[
        b"token",
        b"password",
        b"passwd",
        b"secret",
        b"apikey",
        b"api_key",
        b"api-key",
        b"credential",
        b"privatekey",
        b"private_key",
        b"private-key",
    ];
    SUB.iter().any(|s| contains(&k, s))
        || k.split(|c| !c.is_ascii_alphanumeric())
            .any(|w| matches!(w, b"auth" | b"otp" | b"pat" | b"pass"))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// URL credentials and known token formats inside one argument.
fn scrub_inline(b: &[u8]) -> Vec<u8> {
    scrub_tokens(&scrub_urls(b))
}

/// `scheme://USERINFO@host` → `scheme://<redacted>@host`.
fn scrub_urls(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut rest = b;
    while let Some(i) = rest.windows(3).position(|w| w == b"://") {
        let (head, tail) = rest.split_at(i + 3);
        out.extend_from_slice(head);
        let end = tail
            .iter()
            .position(|c| b"/?#".contains(c) || c.is_ascii_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        match authority.iter().rposition(|&c| c == b'@') {
            Some(at) => {
                out.extend_from_slice(REDACTED);
                out.extend_from_slice(&authority[at..]);
            }
            None => out.extend_from_slice(authority),
        }
        rest = &tail[end..];
    }
    out.extend_from_slice(rest);
    out
}

/// Prefixes of well-known token formats, the extra characters their bodies may contain
/// besides ASCII letters and digits, and the shortest body counted as a token.
const TOKEN_FORMATS: &[(&[u8], &[u8], usize)] = &[
    (b"npm_", b"", 20),
    (b"ghp_", b"", 20),
    (b"gho_", b"", 20),
    (b"ghu_", b"", 20),
    (b"ghs_", b"", 20),
    (b"ghr_", b"", 20),
    (b"github_pat_", b"_", 20),
    (b"glpat-", b"-_", 20),
    (b"xoxb-", b"-", 20),
    (b"xoxp-", b"-", 20),
    (b"sk-", b"-_", 20),
];

fn scrub_tokens(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    'outer: while i < b.len() {
        let at_word_start = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if at_word_start {
            for &(prefix, extra, min) in TOKEN_FORMATS {
                if b[i..].starts_with(prefix) {
                    let body = &b[i + prefix.len()..];
                    let n = body
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric() || extra.contains(c))
                        .count();
                    if n >= min {
                        out.extend_from_slice(prefix);
                        out.extend_from_slice(REDACTED);
                        i += prefix.len() + n;
                        continue 'outer;
                    }
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

// ---- sending -------------------------------------------------------------------------------

/// argc and argv as glibc passes them to `.init_array` functions (as std does for
/// `std::env::args`). [`scrub_cmdline`] overwrites the strings they point at.
static ARGC: AtomicUsize = AtomicUsize::new(0);
static ARGV: AtomicPtr<*mut libc::c_char> = AtomicPtr::new(std::ptr::null_mut());

#[used]
#[unsafe(link_section = ".init_array.00099")]
static CAPTURE_ARGV: extern "C" fn(libc::c_int, *mut *mut libc::c_char, *mut *mut libc::c_char) =
    capture_argv;

extern "C" fn capture_argv(
    argc: libc::c_int,
    argv: *mut *mut libc::c_char,
    _envp: *mut *mut libc::c_char,
) {
    ARGC.store(usize::try_from(argc).unwrap_or(0), Ordering::Relaxed);
    ARGV.store(argv, Ordering::Relaxed);
}

/// Overwrites this process's command line (the memory `/proc/self/cmdline` reads), so it
/// reads as `muzzle-audit`. Only for a forked child: copies of the arguments made earlier
/// (`std::env::args_os`) are unaffected, but later calls would see the blank strings.
pub fn scrub_cmdline() {
    let argc = ARGC.load(Ordering::Relaxed);
    let argv = ARGV.load(Ordering::Relaxed);
    if argv.is_null() || argc == 0 {
        return;
    }
    // The kernel lays the strings out back to back; blank each one, then write the name
    // over the start of the whole run.
    unsafe {
        let first = *argv;
        if first.is_null() {
            return;
        }
        let mut span = 0usize;
        let mut first_len = 0usize;
        let mut contiguous = true;
        for i in 0..argc {
            let p = *argv.add(i);
            if p.is_null() {
                break;
            }
            let n = libc::strlen(p);
            if i == 0 {
                first_len = n;
            }
            contiguous &= p as usize == first as usize + span;
            std::ptr::write_bytes(p, 0, n);
            span += n + 1;
        }
        // Not back to back (someone moved them): only argv[0]'s own bytes are known to be
        // free.
        let room = if contiguous { span - 1 } else { first_len };
        let n = SCRUBBED_NAME.len().min(room);
        std::ptr::copy_nonoverlapping(SCRUBBED_NAME.as_ptr().cast(), first, n);
    }
}

/// Sends `entry` from a forked child with a blanked command line, and waits for it.
fn send_scrubbed(entry: &[u8]) {
    let Some(addr) = journal_addr() else { return };
    match unsafe { libc::fork() } {
        0 => {
            scrub_cmdline();
            send(&addr, entry);
            unsafe { libc::_exit(0) }
        }
        // Without a child the raw command line would reach the journal; drop the entry.
        -1 => {}
        pid => loop {
            let r = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            // ECHILD when the caller ignores SIGCHLD: the child was reaped already.
            if r != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        },
    }
}

fn journal_addr() -> Option<libc::sockaddr_un> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = JOURNAL_SOCKET.as_bytes();
    if path.len() >= addr.sun_path.len() {
        return None;
    }
    for (d, s) in addr.sun_path.iter_mut().zip(path) {
        *d = *s as libc::c_char;
    }
    Some(addr)
}

fn send(addr: &libc::sockaddr_un, entry: &[u8]) {
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return;
        }
        // A stalled journald must not hold up the run for long.
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::sendto(
            fd,
            entry.as_ptr().cast(),
            entry.len(),
            libc::MSG_NOSIGNAL,
            (addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        libc::close(fd);
    }
}

/// Whether the journal socket exists (for `doctor`).
pub fn journal_available() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(JOURNAL_SOCKET).is_ok_and(|m| m.file_type().is_socket())
}

// ---- reading the log -----------------------------------------------------------------------

/// The first argument of `muzzle log`, when it names what to show the runs of.
#[derive(Debug, PartialEq, Eq)]
pub enum LogTarget {
    /// A profile name: every run under that profile, copies of its binary included.
    Profile(String),
    /// A path (anything with a `/`); `muzzle log` maps it to its profile when it can.
    Path(PathBuf),
}

/// Splits `muzzle log`'s arguments into the target and the rest, which go to journalctl.
/// The first argument is the target unless it looks like journalctl's: an option (`-f`), a
/// match (`FIELD=VALUE`) or the `+` between matches.
pub fn log_target(args: &[OsString]) -> (Option<LogTarget>, &[OsString]) {
    let Some(first) = args.first() else {
        return (None, args);
    };
    let b = first.as_bytes();
    if b.is_empty() || b.starts_with(b"-") || b == b"+" || b.contains(&b'=') {
        return (None, args);
    }
    let t = if b.contains(&b'/') {
        LogTarget::Path(PathBuf::from(first))
    } else {
        LogTarget::Profile(first.to_string_lossy().into_owned())
    };
    (Some(t), &args[1..])
}

/// The journalctl match for a profile or for the file that was executed.
pub fn match_profile(name: &str) -> OsString {
    OsString::from(format!("MUZZLE_PROFILE={name}"))
}

pub fn match_binary(path: &Path) -> OsString {
    let mut m = OsString::from("MUZZLE_BINARY=");
    m.push(path);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_targets() {
        let a = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let args = a(&["pnpm", "-f"]);
        let (t, rest) = log_target(&args);
        assert_eq!(t, Some(LogTarget::Profile("pnpm".into())));
        assert_eq!(rest, &a(&["-f"])[..]);
        let args = a(&["/usr/bin/pnpm"]);
        assert_eq!(
            log_target(&args).0,
            Some(LogTarget::Path("/usr/bin/pnpm".into()))
        );
        assert_eq!(
            log_target(&a(&["./pnpm-copy"])).0,
            Some(LogTarget::Path("./pnpm-copy".into()))
        );
        for journalctl_first in [
            &["-f"][..],
            &["--since", "today"],
            &["MUZZLE_DECISION=refused"],
            &["+"],
            &[""],
            &[],
        ] {
            let args = a(journalctl_first);
            let (t, rest) = log_target(&args);
            assert_eq!(t, None, "{journalctl_first:?}");
            assert_eq!(rest, &args[..]);
        }
        assert_eq!(
            match_binary(Path::new("/usr/bin/pnpm")),
            "MUZZLE_BINARY=/usr/bin/pnpm"
        );
    }

    fn r(args: &[&str]) -> Vec<String> {
        let v: Vec<OsString> = args.iter().map(OsString::from).collect();
        redact(&v)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn redacts_flags() {
        assert_eq!(
            r(&["pnpm", "publish", "--otp", "123456", "--tag", "x"]),
            ["pnpm", "publish", "--otp", "<redacted>", "--tag", "x"]
        );
        assert_eq!(
            r(&["pnpm", "--password=hunter2"]),
            ["pnpm", "--password=<redacted>"]
        );
        assert_eq!(
            r(&["pnpm", "--auth-token", "abc", "--x"]),
            ["pnpm", "--auth-token", "<redacted>", "--x"]
        );
        // A flag followed by another flag has no value to hide.
        assert_eq!(
            r(&["pnpm", "--token", "--json"]),
            ["pnpm", "--token", "--json"]
        );
    }

    #[test]
    fn redacts_config_values() {
        assert_eq!(
            r(&[
                "pnpm",
                "config",
                "set",
                "//registry.npmjs.org/:_authToken",
                "s3cr3t"
            ]),
            [
                "pnpm",
                "config",
                "set",
                "//registry.npmjs.org/:_authToken",
                "<redacted>"
            ]
        );
        assert_eq!(
            r(&["pnpm", "config", "set", "//r/:_authToken=s3cr3t"]),
            ["pnpm", "config", "set", "//r/:_authToken=<redacted>"]
        );
        assert_eq!(
            r(&["pnpm", "config", "set", "_auth", "dXNlcjpwYXNz"])[4],
            "<redacted>"
        );
        assert_eq!(
            r(&["pnpm", "config", "set", "registry", "https://r.example"]),
            ["pnpm", "config", "set", "registry", "https://r.example"]
        );
    }

    #[test]
    fn keeps_ordinary_arguments() {
        let plain = [
            "pnpm",
            "add",
            "password-validator",
            "token-utils",
            "--save-dev",
            "--filter=author-tools",
        ];
        assert_eq!(r(&plain), plain);
        // argv[0] is never treated as a key.
        assert_eq!(r(&["token=x"]), ["token=x"]);
    }

    #[test]
    fn redacts_urls_and_token_formats() {
        assert_eq!(
            r(&["pnpm", "add", "git+https://user:pw@github.com/o/r.git"]),
            ["pnpm", "add", "git+https://<redacted>@github.com/o/r.git"]
        );
        assert_eq!(
            r(&["pnpm", "add", "https://ghp_abc@host/x", "https://host/a@b"]),
            [
                "pnpm",
                "add",
                "https://<redacted>@host/x",
                "https://host/a@b"
            ]
        );
        let tok = format!("npm_{}", "A1".repeat(18));
        assert_eq!(
            r(&["pnpm", "exec", "echo", &format!("x:{tok}")]),
            ["pnpm", "exec", "echo", "x:npm_<redacted>"]
        );
        // Too short, or inside a word: not a token.
        assert_eq!(
            r(&["pnpm", "npm_short", "xnpm_AAAAAAAAAAAAAAAAAAAAAAAA"])[1..],
            ["npm_short", "xnpm_AAAAAAAAAAAAAAAAAAAAAAAA"]
        );
    }

    fn parse(entry: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut rest = entry;
        while !rest.is_empty() {
            let nl = rest.iter().position(|&c| c == b'\n').unwrap();
            let line = &rest[..nl];
            if let Some(eq) = line.iter().position(|&c| c == b'=') {
                out.push((
                    String::from_utf8(line[..eq].to_vec()).unwrap(),
                    line[eq + 1..].to_vec(),
                ));
                rest = &rest[nl + 1..];
            } else {
                let len = u64::from_le_bytes(rest[nl + 1..nl + 9].try_into().unwrap()) as usize;
                let v = rest[nl + 9..nl + 9 + len].to_vec();
                assert_eq!(rest[nl + 9 + len], b'\n');
                out.push((String::from_utf8(line.to_vec()).unwrap(), v));
                rest = &rest[nl + 10 + len..];
            }
        }
        out
    }

    #[test]
    fn encodes_native_protocol() {
        let ev = Event {
            source: "handler",
            profile: Some("pnpm".into()),
            binary: Some("/usr/bin/pnpm".into()),
            host: Some(true),
            project: Some("/home/u/p".into()),
        };
        let argv: Vec<OsString> = ["pnpm", "exec", "echo", "a\nb", "--password=x"]
            .iter()
            .map(OsString::from)
            .collect();
        let e = ev.encode(
            Decision::Sandboxed,
            &argv,
            Some(Path::new("/home/u/p/sub")),
            None,
        );
        let f = parse(&e);
        let get = |k: &str| {
            f.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        };
        assert_eq!(get("SYSLOG_IDENTIFIER").as_deref(), Some("muzzle"));
        assert_eq!(get("PRIORITY").as_deref(), Some("6"));
        assert_eq!(get("MUZZLE_DECISION").as_deref(), Some("sandboxed"));
        assert_eq!(get("MUZZLE_PROFILE").as_deref(), Some("pnpm"));
        assert_eq!(get("MUZZLE_HOST").as_deref(), Some("1"));
        assert_eq!(get("MUZZLE_ARGC").as_deref(), Some("5"));
        assert_eq!(
            get("MUZZLE_ARGV").as_deref(),
            Some("pnpm exec echo 'a\nb' '--password=<redacted>'")
        );
        assert!(
            get("MESSAGE")
                .unwrap()
                .starts_with("sandboxed pnpm in /home/u/p/sub: pnpm exec")
        );
        assert!(!String::from_utf8_lossy(&e).contains("=x"));
    }

    /// Sends one entry to the real journal and reads it back. Leaves a `MUZZLE_SOURCE=self-test`
    /// entry in your journal. Needs the journal socket, so not inside a sandbox that hides
    /// /run (such as a muzzled cargo: run the test binary directly then):
    /// `cargo test --lib audit::tests::journal_roundtrip -- --ignored --exact`
    #[test]
    #[ignore]
    fn journal_roundtrip() {
        assert!(
            journal_available(),
            "{JOURNAL_SOCKET} is missing here (inside a sandbox?)"
        );
        let marker = format!("roundtrip-{}", std::process::id());
        let argv: Vec<OsString> = ["pnpm", "--password=hunter2", "a\nb", &marker]
            .iter()
            .map(OsString::from)
            .collect();
        let ev = Event {
            source: "self-test",
            profile: Some("pnpm".into()),
            ..Event::default()
        };
        ev.log(Decision::Sandboxed, &argv, None);
        let mut out = String::new();
        for _ in 0..50 {
            let o = std::process::Command::new("journalctl")
                .args(["-o", "json", "--no-pager", "MUZZLE_SOURCE=self-test"])
                .output()
                .unwrap();
            out = String::from_utf8_lossy(&o.stdout).into_owned();
            if out.contains(&marker) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let line = out
            .lines()
            .rfind(|l| l.contains(&marker))
            .expect("entry not found");
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        eprintln!("{v:#}");
        assert_eq!(
            v["MUZZLE_ARGV"],
            format!("pnpm '--password=<redacted>' 'a\nb' {marker}")
        );
        assert!(!line.contains("hunter2"));
        // The test binary's own command line (the test name) must not reach the journal.
        assert!(
            !v["_CMDLINE"]
                .as_str()
                .unwrap_or("")
                .contains("journal_roundtrip")
        );
    }

    #[test]
    fn scrubs_own_cmdline_in_a_child() {
        // The test binary's own argv stands in for the handler's.
        match unsafe { libc::fork() } {
            0 => {
                // The harness is multithreaded: no allocation in the child.
                scrub_cmdline();
                let mut buf = [0u8; 4096];
                let n = unsafe {
                    let fd = libc::open(c"/proc/self/cmdline".as_ptr(), libc::O_RDONLY);
                    libc::read(fd, buf.as_mut_ptr().cast(), buf.len())
                };
                let shown = &buf[..n.max(0) as usize];
                let name_then_nuls = shown.starts_with(SCRUBBED_NAME)
                    && shown[SCRUBBED_NAME.len()..].iter().all(|&b| b == 0);
                unsafe { libc::_exit(if name_then_nuls { 0 } else { 1 }) }
            }
            pid => {
                assert!(pid > 0);
                let mut st = 0;
                assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
                assert!(
                    libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
                    "status {st}"
                );
            }
        }
    }
}
