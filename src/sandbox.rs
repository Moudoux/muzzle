//! Builds the bwrap command line for a profile. Shared by the handler and `muzzle run`.
//!
//! The mount set follows the original `sandbox` script: read-only `/usr` and a few files
//! from `/etc`, an empty tmpfs `$HOME` with only the profile's paths bound in, the project
//! read-write (except `.git`), the network shared, everything else unshared, and the
//! environment cleared.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::compiled::{Profile, ProjectMode, Vars};
use crate::{Ctx, Result, bail};

pub const BWRAP: &str = "/usr/bin/bwrap";

/// `$HOME` for `uid`, from passwd-format text. Parsed by hand: static glibc and NSS don't mix,
/// and the environment's `$HOME` is not trusted for this.
pub fn home_from_passwd(passwd: &str, uid: u32) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() >= 7 && f[2].parse() == Ok(uid) && f[5].starts_with('/')).then(|| f[5].into())
    })
}

/// Everything about the caller that the argv depends on.
#[derive(Debug, Clone)]
pub struct Context {
    pub vars: Vars,
    pub cwd: PathBuf,
    /// Values for the profile's `env.pass` names that are set and non-empty.
    pub env: Vec<(String, OsString)>,
}

/// The real context of this process: uid's home from /etc/passwd, XDG_* and `env.pass` from
/// the environment, the project from the cwd.
pub fn current(profile: &Profile) -> Result<Context> {
    let passwd = std::fs::read_to_string("/etc/passwd").ctx(|| "/etc/passwd")?;
    let uid = unsafe { libc::getuid() };
    let cwd = std::env::current_dir().ctx(|| "the current directory")?;
    context(profile, uid, &passwd, cwd, |k| std::env::var_os(k))
}

pub fn context(
    profile: &Profile,
    uid: u32,
    passwd: &str,
    cwd: PathBuf,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Context> {
    let Some(home) = home_from_passwd(passwd, uid) else {
        bail!("no home directory for uid {uid} in /etc/passwd");
    };
    let home = home
        .canonicalize()
        .ctx(|| format!("home directory {}", home.display()))?;
    let xdg = |name: &str, default: &str| {
        env(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(default))
    };
    let (data, cache, config) = (
        xdg("XDG_DATA_HOME", ".local/share"),
        xdg("XDG_CACHE_HOME", ".cache"),
        xdg("XDG_CONFIG_HOME", ".config"),
    );
    let project = find_project(&cwd, profile.project, &home)?;
    let env = profile
        .env_pass
        .iter()
        .filter_map(|k| env(k).filter(|v| !v.is_empty()).map(|v| (k.clone(), v)))
        .collect();
    Ok(Context {
        vars: Vars {
            home,
            data,
            cache,
            config,
            project,
        },
        cwd,
        env,
    })
}

/// `git`: the nearest ancestor of `cwd` (or `cwd` itself) holding `.git` (a directory, or a
/// file for worktrees), else `cwd`. Refuses `/` and any directory containing `$HOME`.
pub fn find_project(cwd: &Path, mode: ProjectMode, home: &Path) -> Result<PathBuf> {
    if !cwd.is_absolute() {
        bail!("the current directory {} is not absolute", cwd.display());
    }
    let project = match mode {
        ProjectMode::Cwd => cwd,
        ProjectMode::Git => cwd
            .ancestors()
            .find(|d| d.join(".git").symlink_metadata().is_ok())
            .unwrap_or(cwd),
    };
    if project == Path::new("/") || home.starts_with(project) {
        bail!(
            "refusing to use {} as the project: it contains your home folder; \
             run this from inside a project",
            project.display()
        );
    }
    Ok(project.to_path_buf())
}

/// Lexically normalizes an absolute path; `..` is an error (it could come from an XDG_*
/// value in the environment).
fn normalize(p: &OsStr) -> Result<PathBuf> {
    let path = Path::new(p);
    if !path.is_absolute() {
        bail!("{} is not absolute", path.display());
    }
    let mut out = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => bail!("{} contains `..`", path.display()),
            _ => {}
        }
    }
    Ok(out)
}

/// Checks that `p` is strictly under `home`, both as written and after resolving symlinks
/// in its deepest existing ancestor. `home` must be canonical.
pub fn check_under_home(p: &Path, home: &Path) -> Result<()> {
    let outside = || {
        crate::Error(format!(
            "{} is not inside your home folder {}; muzzle only binds paths under $HOME",
            p.display(),
            home.display()
        ))
    };
    if !p.starts_with(home) || p == home {
        return Err(outside());
    }
    let mut existing = p;
    let mut rest = Vec::new();
    let resolved = loop {
        match existing.canonicalize() {
            Ok(c) => break c,
            Err(_) => {
                rest.push(existing.file_name().unwrap_or_default());
                existing = existing.parent().ok_or_else(outside)?;
            }
        }
    };
    let full: PathBuf = rest.iter().rev().fold(resolved, |acc, n| acc.join(n));
    if !full.starts_with(home) || full == home {
        return Err(outside());
    }
    Ok(())
}

/// Expands and checks a `[home]` template.
fn home_path(ctx: &Context, t: &str) -> Result<PathBuf> {
    let p = normalize(&ctx.vars.expand(t)?)?;
    check_under_home(&p, &ctx.vars.home)?;
    Ok(p)
}

/// Directories to `mkdir -p` before starting the sandbox (`home.create`).
pub fn dirs_to_create(profile: &Profile, ctx: &Context) -> Result<Vec<PathBuf>> {
    profile
        .home_create
        .iter()
        .map(|t| home_path(ctx, t))
        .collect()
}

/// Creates `home.create`, then re-checks each one (mkdir follows symlinks).
pub fn create_dirs(profile: &Profile, ctx: &Context) -> Result<()> {
    for d in dirs_to_create(profile, ctx)? {
        std::fs::create_dir_all(&d).ctx(|| format!("creating {}", d.display()))?;
        check_under_home(&d, &ctx.vars.home)?;
    }
    Ok(())
}

/// bwrap's options, up to but not including `--argv0` / `--`.
pub fn bwrap_args(profile: &Profile, ctx: &Context) -> Result<Vec<OsString>> {
    let mut a: Vec<OsString> = Vec::with_capacity(96);
    let mut push = |items: &[&OsStr]| a.extend(items.iter().map(|s| s.to_os_string()));
    let s = |x: &'static str| OsStr::new(x);

    push(&[s("--unshare-all")]);
    if profile.network {
        push(&[s("--share-net")]);
    }
    push(&[
        s("--die-with-parent"),
        s("--ro-bind"),
        s("/usr"),
        s("/usr"),
        s("--symlink"),
        s("usr/bin"),
        s("/bin"),
        s("--symlink"),
        s("usr/bin"),
        s("/sbin"),
        s("--symlink"),
        s("usr/lib"),
        s("/lib"),
        s("--symlink"),
        s("usr/lib"),
        s("/lib64"),
        s("--proc"),
        s("/proc"),
        s("--dev"),
        s("/dev"),
        s("--tmpfs"),
        s("/tmp"),
        s("--tmpfs"),
        s("/run"),
    ]);
    for p in &profile.system_ro_bind_try {
        push(&[s("--ro-bind-try"), p.as_os_str(), p.as_os_str()]);
    }
    for e in &profile.etc {
        let p = Path::new("/etc").join(e);
        push(&[s("--ro-bind-try"), p.as_os_str(), p.as_os_str()]);
    }
    let v = &ctx.vars;
    push(&[s("--tmpfs"), v.home.as_os_str()]);
    for t in &profile.home_bind {
        let p = home_path(ctx, t)?;
        push(&[s("--bind"), p.as_os_str(), p.as_os_str()]);
    }
    for t in &profile.home_ro_bind_try {
        let p = home_path(ctx, t)?;
        push(&[s("--ro-bind-try"), p.as_os_str(), p.as_os_str()]);
    }
    push(&[s("--bind"), v.project.as_os_str(), v.project.as_os_str()]);
    if profile.git_readonly {
        let g = v.project.join(".git");
        push(&[s("--ro-bind-try"), g.as_os_str(), g.as_os_str()]);
    }
    push(&[s("--chdir"), ctx.cwd.as_os_str(), s("--clearenv")]);
    push(&[s("--setenv"), s("HOME"), v.home.as_os_str()]);
    push(&[s("--setenv"), s("XDG_DATA_HOME"), v.data.as_os_str()]);
    push(&[s("--setenv"), s("XDG_CACHE_HOME"), v.cache.as_os_str()]);
    push(&[s("--setenv"), s("XDG_CONFIG_HOME"), v.config.as_os_str()]);
    for (k, t) in &profile.env_set {
        let val = v.expand(t)?;
        push(&[s("--setenv"), OsStr::new(k), &val]);
    }
    for (k, val) in &ctx.env {
        if !profile.env_set.contains_key(k) {
            push(&[s("--setenv"), OsStr::new(k), val]);
        }
    }
    Ok(a)
}

/// Quotes an argv for display (`muzzle run --print`).
pub fn shell_quote(args: &[OsString]) -> String {
    args.iter()
        .map(|a| {
            let b = a.as_bytes();
            let plain = !b.is_empty()
                && b.iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(c));
            if plain {
                a.to_string_lossy().into_owned()
            } else {
                format!("'{}'", a.to_string_lossy().replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile;

    fn pnpm() -> Profile {
        profile::parse(include_str!("../templates/pnpm.toml"))
            .unwrap()
            .compile("pnpm")
            .unwrap()
    }

    struct Fx {
        _d: tempfile::TempDir,
        home: PathBuf,
        passwd: String,
    }

    fn fixture() -> Fx {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().canonicalize().unwrap().join("home");
        std::fs::create_dir_all(home.join("code/app/.git")).unwrap();
        std::fs::create_dir_all(home.join("code/app/src")).unwrap();
        let passwd = format!(
            "root:x:0:0::/root:/bin/sh\nme:x:1000:1000::{}:/bin/zsh\n",
            home.display()
        );
        Fx {
            _d: d,
            home,
            passwd,
        }
    }

    #[test]
    fn passwd() {
        let t =
            "root:x:0:0::/root:/bin/bash\nu:x:1000:1000:U:/home/u:/bin/zsh\nbad:x:5:5::rel:/x\n";
        assert_eq!(home_from_passwd(t, 1000), Some("/home/u".into()));
        assert_eq!(home_from_passwd(t, 0), Some("/root".into()));
        assert_eq!(home_from_passwd(t, 5), None);
        assert_eq!(home_from_passwd(t, 7), None);
    }

    #[test]
    fn project_root() {
        let f = fixture();
        let src = f.home.join("code/app/src");
        assert_eq!(
            find_project(&src, ProjectMode::Git, &f.home).unwrap(),
            f.home.join("code/app")
        );
        assert_eq!(find_project(&src, ProjectMode::Cwd, &f.home).unwrap(), src);
        // No .git above: the cwd. The home folder and its parents are refused.
        let other = f.home.join("code");
        assert_eq!(
            find_project(&other, ProjectMode::Git, &f.home).unwrap(),
            other
        );
        assert!(find_project(&f.home, ProjectMode::Git, &f.home).is_err());
        assert!(find_project(f.home.parent().unwrap(), ProjectMode::Cwd, &f.home).is_err());
        assert!(find_project(Path::new("/"), ProjectMode::Cwd, &f.home).is_err());
        // A worktree's .git is a file.
        let wt = f.home.join("wt");
        std::fs::create_dir_all(wt.join("sub")).unwrap();
        std::fs::write(wt.join(".git"), "gitdir: x").unwrap();
        assert_eq!(
            find_project(&wt.join("sub"), ProjectMode::Git, &f.home).unwrap(),
            wt
        );
    }

    #[test]
    fn under_home_rule() {
        let f = fixture();
        let h = &f.home;
        check_under_home(&h.join(".cache/pnpm"), h).unwrap();
        assert!(check_under_home(h, h).is_err());
        assert!(check_under_home(Path::new("/etc/x"), h).is_err());
        // A symlink inside $HOME that points outside it.
        std::os::unix::fs::symlink("/tmp", h.join("escape")).unwrap();
        assert!(check_under_home(&h.join("escape/pnpm"), h).is_err());
        assert!(normalize(OsStr::new("/a/../b")).is_err());
        assert_eq!(
            normalize(OsStr::new("/a//./b/")).unwrap(),
            Path::new("/a/b")
        );
    }

    #[test]
    fn xdg_outside_home_fails_closed() {
        let f = fixture();
        let cwd = f.home.join("code/app/src");
        let env = |k: &str| (k == "XDG_CACHE_HOME").then(|| OsString::from("/var/tmp"));
        let ctx = context(&pnpm(), 1000, &f.passwd, cwd.clone(), env).unwrap();
        assert!(bwrap_args(&pnpm(), &ctx).is_err());
        let env = |k: &str| {
            (k == "XDG_CACHE_HOME").then(|| OsString::from(format!("{}/../x", f.home.display())))
        };
        let ctx = context(&pnpm(), 1000, &f.passwd, cwd, env).unwrap();
        assert!(bwrap_args(&pnpm(), &ctx).is_err());
    }

    /// Snapshot of the pnpm profile's argv, with the temp home shown as /HOME.
    #[test]
    fn pnpm_argv_snapshot() {
        let f = fixture();
        let cwd = f.home.join("code/app/src");
        let env = |k: &str| match k {
            "TERM" => Some(OsString::from("xterm-256color")),
            "LANG" => Some(OsString::from("en_US.UTF-8")),
            "NO_COLOR" => Some(OsString::new()), // empty: not passed
            "XDG_CONFIG_HOME" => Some(OsString::from("relative")), // not absolute: default
            _ => None,
        };
        let p = pnpm();
        let ctx = context(&p, 1000, &f.passwd, cwd, env).unwrap();
        let got = shell_quote(&bwrap_args(&p, &ctx).unwrap())
            .replace(&*f.home.to_string_lossy(), "/HOME");
        let want = "--unshare-all --share-net --die-with-parent --ro-bind /usr /usr \
            --symlink usr/bin /bin --symlink usr/bin /sbin --symlink usr/lib /lib \
            --symlink usr/lib /lib64 --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run \
            --ro-bind-try /run/systemd/resolve /run/systemd/resolve \
            --ro-bind-try /etc/resolv.conf /etc/resolv.conf --ro-bind-try /etc/hosts /etc/hosts \
            --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf \
            --ro-bind-try /etc/passwd /etc/passwd --ro-bind-try /etc/group /etc/group \
            --ro-bind-try /etc/localtime /etc/localtime --ro-bind-try /etc/ssl /etc/ssl \
            --ro-bind-try /etc/ca-certificates /etc/ca-certificates \
            --tmpfs /HOME \
            --bind /HOME/.local/share/pnpm/store /HOME/.local/share/pnpm/store \
            --bind /HOME/.cache/pnpm /HOME/.cache/pnpm \
            --ro-bind-try /HOME/.config/pnpm /HOME/.config/pnpm \
            --bind /HOME/code/app /HOME/code/app \
            --ro-bind-try /HOME/code/app/.git /HOME/code/app/.git \
            --chdir /HOME/code/app/src --clearenv \
            --setenv HOME /HOME --setenv XDG_DATA_HOME /HOME/.local/share \
            --setenv XDG_CACHE_HOME /HOME/.cache --setenv XDG_CONFIG_HOME /HOME/.config \
            --setenv PATH /usr/local/bin:/usr/bin \
            --setenv TERM xterm-256color --setenv LANG en_US.UTF-8";
        assert_eq!(got, want);
        assert_eq!(
            dirs_to_create(&p, &ctx).unwrap(),
            vec![
                f.home.join(".local/share/pnpm/store"),
                f.home.join(".cache/pnpm")
            ]
        );
    }

    #[test]
    fn quoting() {
        let a: Vec<OsString> = ["a", "b c", "it's", ""].map(OsString::from).to_vec();
        assert_eq!(shell_quote(&a), "a 'b c' 'it'\\''s' ''");
    }
}
