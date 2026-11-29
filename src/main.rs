//! muzzle: manage profiles and binfmt_misc entries, and run commands in a profile's sandbox.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use muzzle::compiled::{self, Compiled, FileId};
use muzzle::elf::{self, Header};
use muzzle::{audit, binfmt, ns, profile, sandbox};

const PROFILES_DIR: &str = "/etc/muzzle/profiles";
const BINFMT_D: &str = "/etc/binfmt.d";
const TEMPLATES_DIR: &str = "/usr/share/muzzle/templates";
const SCAN_ROOTS: &[&str] = &["/usr", "/opt"];

#[derive(Parser)]
#[command(
    name = "muzzle",
    version,
    about = "Force chosen binaries to always run inside a bubblewrap sandbox",
    long_about = "Force chosen binaries to always run inside a bubblewrap sandbox that can only \
                  write the current project. binfmt_misc catches every exec of a protected \
                  binary. This prevents accidental unsandboxed runs; it is not a security \
                  boundary against code already running as you."
)]
struct Cli {
    /// Print machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Print only errors and warnings.
    #[arg(long, short, global = true)]
    quiet: bool,
    /// Prefix for config and state paths (/etc/muzzle, /etc/binfmt.d, /var/lib/muzzle,
    /// /usr/share/muzzle), for tests. Live binfmt_misc entries are always the kernel's.
    #[arg(long, global = true, value_name = "DIR", default_value = "/")]
    root: PathBuf,
    /// The handler that entries point at.
    #[arg(long, global = true, value_name = "PATH", default_value = binfmt::HANDLER)]
    handler: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a profile after the safety checks (doesn't register it; run `apply` next).
    Add {
        name: String,
        /// The binary to protect.
        #[arg(long)]
        binary: PathBuf,
        /// Start from /usr/share/muzzle/templates/<TEMPLATE>.toml.
        #[arg(long)]
        template: Option<String>,
        /// Overwrite an existing profile, and allow binaries from critical packages.
        #[arg(long)]
        force: bool,
    },
    /// Delete a profile (run `apply` next to unregister it).
    Remove { name: String },
    /// Show the profiles and whether their entries are live.
    List,
    /// Compile the profiles, write /etc/binfmt.d files and sync the live entries.
    Apply {
        /// Show what would change without changing anything.
        #[arg(long)]
        dry_run: bool,
        /// Do nothing when muzzle has never been configured (for the pacman hook).
        #[arg(long)]
        if_configured: bool,
    },
    /// Exit 0 when everything is in sync, 1 when `apply` is needed, 2 on errors.
    Check,
    /// Diagnose the installation, the kernel and every profile.
    Doctor,
    /// Run a command in a profile's sandbox (unprivileged; for testing profiles).
    Run {
        /// A profile name, or a path to a profile file.
        profile: String,
        /// Print the bwrap command line instead of running it.
        #[arg(long)]
        print: bool,
        #[arg(last = true, required = true, value_name = "CMD")]
        cmd: Vec<OsString>,
    },
    /// Unregister and delete every muzzle entry and binfmt.d file; keeps the profiles.
    Uninstall,
    /// Show the audit log: `journalctl SYSLOG_IDENTIFIER=muzzle` plus ARGS (e.g. `-f`,
    /// `--since today`, `MUZZLE_DECISION=refused`, `-o verbose`). A first argument that is a
    /// profile name or a binary's path (`muzzle log pnpm`, `muzzle log /usr/bin/pnpm`) shows
    /// only that binary's runs.
    Log {
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "ARGS"
        )]
        args: Vec<OsString>,
    },
    /// Internal: test userns + binfmt_misc + the T flag in a throwaway namespace.
    #[command(hide = true)]
    Probe,
}

struct App {
    json: bool,
    quiet: bool,
    root: PathBuf,
    handler: PathBuf,
}

/// A command's result: JSON for `--json`, text otherwise, and the exit code.
struct Report {
    json: Value,
    text: String,
    code: u8,
}

impl Report {
    fn ok(json: Value, text: impl Into<String>) -> Report {
        Report {
            json,
            text: text.into(),
            code: 0,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let app = App {
        json: cli.json,
        quiet: cli.quiet,
        root: cli.root,
        handler: cli.handler,
    };
    let result = match cli.cmd {
        Cmd::Add {
            name,
            binary,
            template,
            force,
        } => add(&app, &name, &binary, template.as_deref(), force),
        Cmd::Remove { name } => remove(&app, &name),
        Cmd::List => list(&app),
        Cmd::Apply {
            dry_run,
            if_configured,
        } => apply(&app, dry_run, if_configured),
        Cmd::Check => check(&app),
        Cmd::Doctor => doctor(&app),
        Cmd::Run {
            profile,
            print,
            cmd,
        } => run(&app, &profile, print, cmd),
        Cmd::Uninstall => uninstall(&app),
        Cmd::Log { args } => log(&app, args),
        Cmd::Probe => return probe(),
    };
    match result {
        Ok(r) => {
            if app.json {
                println!("{}", r.json);
            } else if !app.quiet && !r.text.is_empty() {
                print!("{}", r.text);
            }
            ExitCode::from(r.code)
        }
        Err(e) => {
            if app.json {
                println!("{}", json!({ "error": format!("{e:#}") }));
            } else {
                eprintln!("muzzle: {e:#}");
            }
            ExitCode::from(2)
        }
    }
}

impl App {
    /// An absolute config/state path under `--root`.
    fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    fn profile_path(&self, name: &str) -> PathBuf {
        self.path(PROFILES_DIR).join(format!("{name}.toml"))
    }

    fn need_root(&self, cmd: &str) -> Result<()> {
        if unsafe { libc::geteuid() } != 0 && self.root == Path::new("/") {
            bail!("this needs root: run `sudo muzzle {cmd}`");
        }
        Ok(())
    }
}

// ---- profiles and binaries -------------------------------------------------------------

/// Profile names and files in /etc/muzzle/profiles, sorted.
fn profile_files(app: &App) -> Result<Vec<(String, PathBuf)>> {
    let dir = app.path(PROFILES_DIR);
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| dir.display().to_string()),
    };
    let mut out = Vec::new();
    for e in rd {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "toml") {
            let name = p
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            out.push((name, p));
        }
    }
    out.sort();
    Ok(out)
}

fn read_profile(name: &str, path: &Path) -> Result<compiled::Profile> {
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let pf = profile::parse(&text).with_context(|| path.display().to_string())?;
    pf.compile(name).with_context(|| path.display().to_string())
}

/// A profile whose binary passed the checks.
#[derive(Debug, Clone)]
struct Desired {
    name: String,
    profile: compiled::Profile,
    header: Header,
    /// (dev, ino) of the binary, so the scan can recognise the binary itself.
    id: (u64, u64),
    real: PathBuf,
}

/// The packages owning `path`, according to pacman or dpkg (empty if unowned or neither is
/// installed).
fn owner_packages(path: &Path) -> Vec<String> {
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd)
            .args(args)
            .arg(path)
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if let Some(out) = run("pacman", &["-Qqo"]) {
        return out.split_whitespace().map(str::to_string).collect();
    }
    // `pkg1, pkg2:arch: /path` (one line per match; diversions start with "diversion").
    run("dpkg-query", &["-S"])
        .map(|out| {
            out.lines()
                .filter(|l| !l.starts_with("diversion "))
                .filter_map(|l| l.rsplit_once(": ").map(|(pkgs, _)| pkgs))
                .flat_map(|pkgs| pkgs.split(", "))
                .map(|p| p.split(':').next().unwrap_or(p).trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The safety rails for one binary: ELF regular file, not setuid/setgid, not denylisted,
/// not from a critical package unless allowed.
fn check_binary(binary: &Path, allow_critical: bool) -> Result<(Header, (u64, u64), PathBuf)> {
    let real = binary
        .canonicalize()
        .with_context(|| binary.display().to_string())?;
    for p in [binary, real.as_path()] {
        if let Some(what) = profile::denied(p) {
            bail!(
                "{} is on the denylist ({what}): sandboxing it could break the system",
                p.display()
            );
        }
    }
    let f = std::fs::File::open(&real).with_context(|| real.display().to_string())?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("{} is not a regular file", real.display());
    }
    if m.mode() & 0o6000 != 0 {
        bail!(
            "{} is setuid or setgid; muzzle refuses those",
            real.display()
        );
    }
    if m.mode() & 0o111 == 0 {
        bail!("{} is not executable", real.display());
    }
    let e = elf::parse(&f).map_err(|e| anyhow!("{}: {e}", real.display()))?;
    if !allow_critical
        && let Some(pkg) = owner_packages(&real)
            .into_iter()
            .find(|p| profile::CRITICAL_PACKAGES.contains(&p.as_str()))
    {
        bail!(
            "{} belongs to the package {pkg}, which looks critical; use `muzzle add --force` \
                 (or `allow_critical = true` in the profile) if you really mean it",
            real.display()
        );
    }
    Ok((e.header, (m.dev(), m.ino()), real))
}

fn load_desired(name: &str, path: &Path) -> Result<Desired> {
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let pf = profile::parse(&text).with_context(|| path.display().to_string())?;
    let p = pf
        .compile(name)
        .with_context(|| path.display().to_string())?;
    let (header, id, real) =
        check_binary(&p.binary, pf.allow_critical).with_context(|| format!("profile {name}"))?;
    Ok(Desired {
        name: name.to_string(),
        profile: p,
        header,
        id,
        real,
    })
}

// ---- header collision scan -------------------------------------------------------------

#[derive(Debug, Serialize)]
struct Hit {
    profile: String,
    path: PathBuf,
    /// True when the file is byte-identical to the profile's binary (a copy, sandboxed too).
    identical: bool,
}

fn sha256_file(p: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// Calls `f` for every regular file under `roots` (not following symlinks), from several
/// threads. Directories it can't read are skipped.
fn walk_parallel(roots: &[&str], f: impl Fn(&std::fs::DirEntry) + Sync) {
    use std::sync::{Condvar, Mutex};
    // (directories still to read, workers busy reading one)
    let queue = Mutex::new((roots.iter().map(PathBuf::from).collect::<Vec<_>>(), 0usize));
    let cv = Condvar::new();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let dir = {
                        let mut q = queue.lock().unwrap();
                        loop {
                            if let Some(d) = q.0.pop() {
                                q.1 += 1;
                                break d;
                            }
                            if q.1 == 0 {
                                cv.notify_all();
                                return;
                            }
                            q = cv.wait(q).unwrap();
                        }
                    };
                    let mut subdirs = Vec::new();
                    if let Ok(rd) = std::fs::read_dir(&dir) {
                        for e in rd.flatten() {
                            match e.file_type() {
                                Ok(ft) if ft.is_dir() => subdirs.push(e.path()),
                                Ok(ft) if ft.is_file() => f(&e),
                                _ => {}
                            }
                        }
                    }
                    let mut q = queue.lock().unwrap();
                    q.0.extend(subdirs);
                    q.1 -= 1;
                    cv.notify_all();
                }
            });
        }
    });
}

/// Finds other files under /usr and /opt with a profile's header. Files smaller than the
/// header's own section table can't be well-formed ELF files with that header, so only
/// files at least that big are opened (a stat-only pass for almost everything).
fn scan(desired: &[Desired]) -> Vec<Hit> {
    if desired.is_empty() {
        return Vec::new();
    }
    let min = desired
        .iter()
        .map(|d| elf::min_size(&d.header))
        .min()
        .unwrap_or(0)
        .max(64);
    let found = std::sync::Mutex::new(Vec::new());
    walk_parallel(SCAN_ROOTS, |e| {
        let Ok(m) = e.metadata() else { return };
        if m.len() < min {
            return;
        }
        let Ok(h) = std::fs::File::open(e.path()).and_then(|f| elf::read_header(&f)) else {
            return;
        };
        for (i, d) in desired.iter().enumerate() {
            if h == d.header && (m.dev(), m.ino()) != d.id {
                found.lock().unwrap().push((i, e.path()));
            }
        }
    });
    let mut hashes: Vec<Option<[u8; 32]>> = vec![None; desired.len()];
    let mut hits: Vec<Hit> = found
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|(i, path)| {
            let d = &desired[i];
            let want = *hashes[i].get_or_insert_with(|| sha256_file(&d.real).unwrap_or_default());
            let identical = sha256_file(&path).is_ok_and(|s| s == want);
            Hit {
                profile: d.name.clone(),
                path,
                identical,
            }
        })
        .collect();
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    hits
}

/// The result of loading every profile.
struct DesiredSet {
    desired: Vec<Desired>,
    /// Identical copies of a profile's binary; they are sandboxed too.
    notes: Vec<Hit>,
    /// Profiles that failed to load (binary gone, not executable, bad TOML, ...), with the
    /// error. They are left out, so `apply` unregisters their entries: failing open for one
    /// broken profile beats the pacman hook erroring on every transaction.
    skipped: Vec<(String, String)>,
}

impl DesiredSet {
    fn warn(&self, app: &App) {
        if app.json {
            return;
        }
        for (name, e) in &self.skipped {
            eprintln!("muzzle: warning: skipping profile {name}: {e}");
        }
    }

    fn skipped_json(&self) -> Value {
        self.skipped
            .iter()
            .map(|(name, error)| json!({ "profile": name, "error": error }))
            .collect()
    }
}

/// Loads and validates every profile, and checks headers against each other and the scan.
/// A profile that fails on its own is skipped; collisions between headers are errors.
fn desired_all(app: &App) -> Result<DesiredSet> {
    let mut desired = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    for (name, path) in profile_files(app)? {
        match profile::check_name(&name)
            .map_err(anyhow::Error::from)
            .and_then(|_| load_desired(&name, &path))
        {
            Ok(d) => desired.push(d),
            Err(e) => skipped.push((name, format!("{e:#}"))),
        }
    }
    for (i, a) in desired.iter().enumerate() {
        for b in &desired[i + 1..] {
            if a.header == b.header {
                errors.push(format!(
                    "profiles {} and {} have binaries with the same header",
                    a.name, b.name
                ));
            }
        }
    }
    let hits = scan(&desired);
    for h in hits.iter().filter(|h| !h.identical) {
        errors.push(format!(
            "{} has the same 64-byte header as the binary of profile {} but different contents; \
             it would be sandboxed too",
            h.path.display(),
            h.profile
        ));
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n"));
    }
    Ok(DesiredSet {
        desired,
        notes: hits.into_iter().filter(|h| h.identical).collect(),
        skipped,
    })
}

// ---- plan ------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Write {
        path: PathBuf,
        #[serde(skip)]
        content: String,
    },
    Remove {
        path: PathBuf,
    },
    Unregister {
        entry: String,
        reason: &'static str,
    },
    Register {
        entry: String,
        #[serde(skip)]
        line: String,
    },
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::Write { path, .. } => write!(f, "write {}", path.display()),
            Action::Remove { path } => write!(f, "remove {}", path.display()),
            Action::Unregister { entry, reason } => write!(f, "unregister {entry} ({reason})"),
            Action::Register { entry, .. } => write!(f, "register {entry}"),
        }
    }
}

fn conf_path(app: &App, name: &str) -> PathBuf {
    app.path(BINFMT_D)
        .join(format!("{}.conf", binfmt::entry_name(name)))
}

/// Existing /etc/binfmt.d/muzzle-*.conf files.
fn conf_files(app: &App) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(app.path(BINFMT_D)) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy();
            n.starts_with(binfmt::PREFIX) && n.ends_with(".conf")
        })
        .collect();
    v.sort();
    v
}

/// The compiled.json that `apply` would write for these profiles.
fn compile_all(app: &App, desired: &[Desired]) -> Result<Compiled> {
    let handler = FileId::of(&app.handler).with_context(|| {
        format!(
            "muzzle-handler not found at {}; is muzzle installed?",
            app.handler.display()
        )
    })?;
    Ok(Compiled {
        version: compiled::VERSION,
        host_userns: ns::userns_ino()?,
        handler,
        profiles: desired
            .iter()
            .map(|d| (elf::hex(&d.header), d.profile.clone()))
            .collect(),
    })
}

fn plan(app: &App, set: &DesiredSet) -> Result<Vec<Action>> {
    let desired = &set.desired;
    let mut actions = Vec::new();
    let new = compile_all(app, desired)?;
    let text = serde_json::to_string_pretty(&new)? + "\n";
    let cpath = app.path(compiled::PATH);
    let old_text = std::fs::read_to_string(&cpath).ok();
    let old: Option<Compiled> = old_text
        .as_deref()
        .and_then(|t| serde_json::from_str(t).ok());
    if old_text.as_deref() != Some(text.as_str()) {
        actions.push(Action::Write {
            path: cpath,
            content: text,
        });
    }

    let mut wanted_confs = BTreeSet::new();
    let mut lines = Vec::new();
    for d in desired {
        let line = binfmt::register_line(&d.name, &d.header, &app.handler)?;
        let path = conf_path(app, &d.name);
        let content = format!(
            "# Written by `muzzle apply` from {}/{}.toml; don't edit.\n{line}\n",
            PROFILES_DIR, d.name
        );
        if std::fs::read_to_string(&path).ok().as_deref() != Some(content.as_str()) {
            actions.push(Action::Write {
                path: path.clone(),
                content,
            });
        }
        wanted_confs.insert(path);
        lines.push((binfmt::entry_name(&d.name), d, line));
    }
    for p in conf_files(app) {
        if !wanted_confs.contains(&p) {
            actions.push(Action::Remove { path: p });
        }
    }

    let dir = Path::new(binfmt::DIR);
    if binfmt::status(dir).is_none() {
        bail!("binfmt_misc isn't mounted at {}", dir.display());
    }
    // The entries pin the handler file they were registered with (F). If the file on disk
    // is a different one now (a package upgrade), re-register so the new one is used.
    let handler_changed = old.as_ref().is_none_or(|o| o.handler != new.handler);
    let live = binfmt::muzzle_entries(dir)?;
    for entry in &live {
        let Some((_, d, line)) = lines.iter().find(|(e, _, _)| e == entry) else {
            let skipped = set
                .skipped
                .iter()
                .any(|(n, _)| binfmt::entry_name(n) == *entry);
            actions.push(Action::Unregister {
                entry: entry.clone(),
                reason: if skipped {
                    "invalid profile"
                } else {
                    "no profile"
                },
            });
            continue;
        };
        let current = binfmt::read_entry(dir, entry)?;
        let reason = match current {
            Some(e) if !e.matches(&d.header, &app.handler) => Some("changed"),
            Some(_) if handler_changed => Some("handler file changed"),
            _ => None,
        };
        if let Some(reason) = reason {
            actions.push(Action::Unregister {
                entry: entry.clone(),
                reason,
            });
            actions.push(Action::Register {
                entry: entry.clone(),
                line: line.clone(),
            });
        }
    }
    for (entry, _, line) in &lines {
        if !live.contains(entry) {
            actions.push(Action::Register {
                entry: entry.clone(),
                line: line.clone(),
            });
        }
    }
    Ok(actions)
}

/// Writes a file atomically with mode 0644, creating its directory (0755) if needed.
fn write_atomic(path: &Path, content: &str) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    if !dir.exists() {
        std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)
            .with_context(|| tmp.display().to_string())?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| path.display().to_string())?;
    Ok(())
}

fn execute(actions: &[Action]) -> Result<()> {
    let dir = Path::new(binfmt::DIR);
    for a in actions {
        match a {
            Action::Write { path, content } => write_atomic(path, content)?,
            Action::Remove { path } => {
                std::fs::remove_file(path).with_context(|| path.display().to_string())?
            }
            Action::Unregister { entry, .. } => binfmt::unregister(dir, entry)?,
            Action::Register { line, .. } => binfmt::register(dir, line)?,
        }
    }
    Ok(())
}

fn actions_text(actions: &[Action], none: &str) -> String {
    if actions.is_empty() {
        return format!("{none}\n");
    }
    actions.iter().map(|a| format!("{a}\n")).collect()
}

fn notes_text(notes: &[Hit]) -> String {
    notes
        .iter()
        .map(|h| {
            format!(
                "note: {} is a copy of profile {}'s binary; it is sandboxed too\n",
                h.path.display(),
                h.profile
            )
        })
        .collect()
}

// ---- commands --------------------------------------------------------------------------

fn configured(app: &App) -> Result<bool> {
    let live = binfmt::muzzle_entries(Path::new(binfmt::DIR)).unwrap_or_default();
    Ok(!profile_files(app)?.is_empty()
        || !conf_files(app).is_empty()
        || !live.is_empty()
        || app.path(compiled::PATH).exists())
}

fn apply(app: &App, dry_run: bool, if_configured: bool) -> Result<Report> {
    if if_configured && !configured(app)? {
        return Ok(Report::ok(
            json!({ "configured": false, "actions": [] }),
            "",
        ));
    }
    if !dry_run {
        app.need_root("apply")?;
    }
    let set = desired_all(app)?;
    let actions = plan(app, &set)?;
    set.warn(app);
    if !dry_run {
        execute(&actions)?;
    }
    let text = notes_text(&set.notes)
        + &actions_text(&actions, "nothing to do")
            .lines()
            .map(|l| {
                if dry_run && !actions.is_empty() {
                    format!("would {l}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect::<String>();
    Ok(Report::ok(
        json!({
            "dry_run": dry_run,
            "actions": actions,
            "notes": set.notes,
            "skipped": set.skipped_json(),
        }),
        text,
    ))
}

fn check(app: &App) -> Result<Report> {
    let set = desired_all(app)?;
    let actions = plan(app, &set)?;
    set.warn(app);
    let in_sync = actions.is_empty();
    let text = if in_sync {
        "in sync\n".to_string()
    } else {
        format!("apply needed:\n{}", actions_text(&actions, ""))
    };
    Ok(Report {
        json: json!({ "in_sync": in_sync, "actions": actions, "skipped": set.skipped_json() }),
        text,
        code: if in_sync { 0 } else { 1 },
    })
}

fn add(
    app: &App,
    name: &str,
    binary: &Path,
    template: Option<&str>,
    force: bool,
) -> Result<Report> {
    app.need_root("add")?;
    profile::check_name(name)?;
    let path = app.profile_path(name);
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite it)",
            path.display()
        );
    }
    if !binary.is_absolute() {
        bail!("--binary must be an absolute path");
    }
    // Run the critical-package check first so the error says what --force would allow.
    let critical = check_binary(binary, false).err();
    let (header, id, real) = check_binary(binary, force)?;
    let allow_critical =
        force && critical.is_some_and(|e| e.to_string().contains("looks critical"));

    let quoted = toml::Value::String(binary.to_string_lossy().into_owned()).to_string();
    let mut text = match template {
        Some(t) => {
            profile::check_name(t)?;
            let tp = app.path(TEMPLATES_DIR).join(format!("{t}.toml"));
            let body = std::fs::read_to_string(&tp)
                .with_context(|| format!("template {}", tp.display()))?;
            let mut replaced = false;
            let lines: Vec<String> = body
                .lines()
                .map(|l| {
                    let key = l.trim_start();
                    if !replaced
                        && key.starts_with("binary")
                        && key["binary".len()..].trim_start().starts_with('=')
                    {
                        replaced = true;
                        format!("binary = {quoted}")
                    } else {
                        l.to_string()
                    }
                })
                .collect();
            if !replaced {
                bail!("template {} has no `binary = ...` line", tp.display());
            }
            lines.join("\n") + "\n"
        }
        None => format!(
            "# muzzle profile; see the README for the keys and their defaults.\nbinary = {quoted}\n"
        ),
    };
    if allow_critical {
        text = text.replacen(
            &format!("binary = {quoted}\n"),
            &format!("binary = {quoted}\nallow_critical = true\n"),
            1,
        );
    }
    let profile = profile::parse(&text)?.compile(name)?;
    let d = Desired {
        name: name.to_string(),
        profile,
        header,
        id,
        real,
    };
    for (n, p) in profile_files(app)? {
        if n != name && load_desired(&n, &p).is_ok_and(|o| o.header == d.header) {
            bail!("profile {n} already protects a binary with this header");
        }
    }
    let hits = scan(std::slice::from_ref(&d));
    let bad: Vec<String> = hits
        .iter()
        .filter(|h| !h.identical)
        .map(|h| h.path.display().to_string())
        .collect();
    if !bad.is_empty() {
        bail!(
            "these files share {}'s 64-byte header but differ from it, so they would be sandboxed too:\n{}",
            binary.display(),
            bad.join("\n")
        );
    }
    write_atomic(&path, &text)?;
    let text_out = notes_text(&hits)
        + &format!(
            "wrote {}\nrun `sudo muzzle apply` to register it\n",
            path.display()
        );
    Ok(Report::ok(
        json!({ "profile": name, "path": path, "notes": hits }),
        text_out,
    ))
}

fn remove(app: &App, name: &str) -> Result<Report> {
    app.need_root("remove")?;
    profile::check_name(name)?;
    let path = app.profile_path(name);
    std::fs::remove_file(&path).with_context(|| path.display().to_string())?;
    Ok(Report::ok(
        json!({ "removed": path }),
        format!(
            "removed {}\nrun `sudo muzzle apply` to unregister it\n",
            path.display()
        ),
    ))
}

fn list(app: &App) -> Result<Report> {
    let dir = Path::new(binfmt::DIR);
    let mut rows = Vec::new();
    let mut text = String::new();
    for (name, path) in profile_files(app)? {
        let entry = binfmt::entry_name(&name);
        let live = binfmt::read_entry(dir, &entry).ok().flatten();
        let (binary, hash, state) = match load_desired(&name, &path) {
            Ok(d) => {
                let hash = elf::hex(&Sha256::digest(d.header)[..6]);
                let state = match &live {
                    Some(e) if e.matches(&d.header, &app.handler) => "live",
                    Some(_) => "stale",
                    None => "not applied",
                };
                (
                    d.profile.binary.display().to_string(),
                    hash,
                    state.to_string(),
                )
            }
            Err(e) => (String::new(), String::new(), format!("error: {e:#}")),
        };
        text += &format!("{name:<16} {binary:<32} {hash:<12} {state}\n");
        rows.push(json!({ "name": name, "binary": binary, "header_sha256": hash, "state": state }));
    }
    if rows.is_empty() {
        text = format!("no profiles in {}\n", app.path(PROFILES_DIR).display());
    }
    Ok(Report::ok(json!({ "profiles": rows }), text))
}

fn uninstall(app: &App) -> Result<Report> {
    app.need_root("uninstall")?;
    let dir = Path::new(binfmt::DIR);
    let mut done = Vec::new();
    if binfmt::status(dir).is_some() {
        for e in binfmt::muzzle_entries(dir)? {
            binfmt::unregister(dir, &e)?;
            done.push(format!("unregister {e}"));
        }
    }
    for p in conf_files(app) {
        std::fs::remove_file(&p).with_context(|| p.display().to_string())?;
        done.push(format!("remove {}", p.display()));
    }
    let c = app.path(compiled::PATH);
    if c.exists() {
        std::fs::remove_file(&c).with_context(|| c.display().to_string())?;
        done.push(format!("remove {}", c.display()));
    }
    let text: String = if done.is_empty() {
        "nothing to do\n".into()
    } else {
        done.iter().map(|l| format!("{l}\n")).collect()
    };
    Ok(Report::ok(json!({ "actions": done }), text))
}

fn run(app: &App, name: &str, print: bool, cmd: Vec<OsString>) -> Result<Report> {
    let (name, path) = if name.contains('/') {
        let p = PathBuf::from(name);
        let stem = p
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        (stem, p)
    } else {
        (name.to_string(), app.profile_path(name))
    };
    let p = read_profile(&name, &path)?;
    let ctx = sandbox::current(&p)?;
    if !print {
        sandbox::create_dirs(&p, &ctx)?;
    }
    let logged = cmd.clone();
    let mut args = sandbox::bwrap_args(&p, &ctx)?;
    args.push("--".into());
    args.extend(cmd);
    if print {
        let mut full = vec![OsString::from(sandbox::BWRAP)];
        full.extend(args.iter().cloned());
        let argv: Vec<String> = full
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        return Ok(Report::ok(
            json!({ "argv": argv }),
            sandbox::shell_quote(&full) + "\n",
        ));
    }
    ns::enter_private_binfmt().map_err(|e| anyhow!("loop guard: {e}"))?;
    audit::Event {
        source: "run",
        profile: Some(name),
        binary: None,
        host: None,
        project: Some(ctx.vars.project.clone()),
    }
    .log(audit::Decision::Sandboxed, &logged, None);
    let err = std::process::Command::new(sandbox::BWRAP)
        .args(&args)
        .exec();
    bail!("exec {}: {err}", sandbox::BWRAP)
}

fn log(app: &App, args: Vec<OsString>) -> Result<Report> {
    let (target, rest) = audit::log_target(&args);
    let mut cmd = std::process::Command::new("journalctl");
    cmd.arg(format!("SYSLOG_IDENTIFIER={}", audit::IDENTIFIER));
    if let Some(t) = target {
        cmd.arg(log_match(app, t)?);
    }
    let err = cmd.args(rest).exec();
    bail!("exec journalctl: {err}")
}

/// The journalctl match for `muzzle log TARGET`. A path is looked up among the profiles'
/// binaries (after resolving symlinks), so `/usr/bin/pnpm` also shows runs of copies; a path
/// no profile protects matches only runs of that file.
fn log_match(app: &App, target: audit::LogTarget) -> Result<OsString> {
    match target {
        audit::LogTarget::Profile(name) => {
            profile::check_name(&name)?;
            if !app.quiet && !app.path(PROFILES_DIR).join(format!("{name}.toml")).exists() {
                eprintln!("muzzle: note: no profile {name}; showing its past runs, if any");
            }
            Ok(audit::match_profile(&name))
        }
        audit::LogTarget::Path(path) => {
            let real = std::fs::canonicalize(&path).unwrap_or(path);
            for (name, file) in profile_files(app)? {
                let binary = std::fs::read_to_string(&file)
                    .ok()
                    .and_then(|t| profile::parse(&t).ok())
                    .map(|pf| std::fs::canonicalize(&pf.binary).unwrap_or(pf.binary));
                if binary.as_deref() == Some(real.as_path()) {
                    return Ok(audit::match_profile(&name));
                }
            }
            if !app.quiet {
                eprintln!(
                    "muzzle: note: no profile protects {}; showing runs of that file only",
                    real.display()
                );
            }
            Ok(audit::match_binary(&real))
        }
    }
}

/// `muzzle probe`, run in a child by `doctor`: exit 0 if a private userns can mount
/// binfmt_misc and register a TF entry; 3 = no userns, 4 = no binfmt_misc mount, 5 = T or F
/// rejected.
fn probe() -> ExitCode {
    if let Err(e) = ns::enter_private_binfmt_as(0, 0) {
        eprintln!("{e}");
        return ExitCode::from(if e.step.starts_with("mount") { 4 } else { 3 });
    }
    let interp = std::env::current_exe().unwrap_or_else(|_| "/proc/self/exe".into());
    let line = format!(
        ":muzzle-probe:M:0:\\x7f\\x4d\\x5a\\x4c::{}:TF",
        interp.display()
    );
    match binfmt::register(Path::new(binfmt::DIR), &line) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(5)
        }
    }
}

// ---- doctor ----------------------------------------------------------------------------

#[derive(Serialize)]
struct Finding {
    check: String,
    status: &'static str,
    detail: String,
}

fn doctor(app: &App) -> Result<Report> {
    let mut f: Vec<Finding> = Vec::new();
    let mut add = |check: &str, status: &'static str, detail: String| {
        f.push(Finding {
            check: check.to_string(),
            status,
            detail,
        })
    };
    let dir = Path::new(binfmt::DIR);

    match binfmt::status(dir) {
        Some(true) => add(
            "binfmt_misc",
            "ok",
            format!("mounted at {} and enabled", dir.display()),
        ),
        Some(false) => add(
            "binfmt_misc",
            "fail",
            "disabled globally (status is 0)".into(),
        ),
        None => add(
            "binfmt_misc",
            "fail",
            format!("not mounted at {}", dir.display()),
        ),
    }

    let probe = std::process::Command::new("/proc/self/exe")
        .arg("probe")
        .output();
    match probe {
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            match o.status.code() {
                Some(0) => add(
                    "kernel",
                    "ok",
                    "user namespaces, private binfmt_misc and the T and F flags work".into(),
                ),
                Some(3) => add(
                    "kernel",
                    "fail",
                    format!("can't create a user namespace: {err}"),
                ),
                Some(4) => add(
                    "kernel",
                    "fail",
                    format!("can't mount binfmt_misc in a user namespace: {err}"),
                ),
                Some(5) => add(
                    "kernel",
                    "fail",
                    format!("the T or F flag was rejected: {err}"),
                ),
                _ => add("kernel", "fail", format!("probe failed: {err}")),
            }
        }
        Err(e) => add("kernel", "fail", format!("couldn't run the probe: {e}")),
    }

    match std::fs::metadata(sandbox::BWRAP) {
        Ok(m) if m.mode() & 0o111 != 0 => {
            let suid = if m.mode() & 0o4000 != 0 {
                " (setuid)"
            } else {
                ""
            };
            add("bwrap", "ok", format!("{}{suid}", sandbox::BWRAP))
        }
        _ => add(
            "bwrap",
            "fail",
            format!("{} is missing; install bubblewrap", sandbox::BWRAP),
        ),
    }

    if audit::journal_available() {
        add(
            "audit log",
            "ok",
            format!(
                "runs are logged to the journal ({}); see `muzzle log`",
                audit::JOURNAL_SOCKET
            ),
        );
    } else {
        add(
            "audit log",
            "warn",
            format!(
                "{} is missing: runs aren't logged (is systemd-journald running?)",
                audit::JOURNAL_SOCKET
            ),
        );
    }

    let handler_id = FileId::of(&app.handler).ok();
    match std::fs::File::open(&app.handler)
        .map_err(|e| e.to_string())
        .and_then(|h| elf::parse(&h).map_err(|e| e.0))
    {
        Ok(e) if e.interp.is_none() => add(
            "handler",
            "ok",
            format!("{} (static)", app.handler.display()),
        ),
        Ok(_) => add(
            "handler",
            "fail",
            format!(
                "{} is dynamically linked; it must be static to run inside containers",
                app.handler.display()
            ),
        ),
        Err(e) => add("handler", "fail", format!("{}: {e}", app.handler.display())),
    }

    let cpath = app.path(compiled::PATH);
    let comp = compiled::load(&cpath);
    let userns = ns::userns_ino().unwrap_or(0);
    let comp = match comp {
        Ok(Some(c)) => {
            add(
                "compiled.json",
                "ok",
                format!(
                    "{} is root-owned and not writable by others",
                    cpath.display()
                ),
            );
            if c.host_userns != userns {
                add(
                    "namespace",
                    "warn",
                    format!(
                        "this shell is in user namespace {userns}, not {} where apply ran; \
                     binaries started here pass through unsandboxed",
                        c.host_userns
                    ),
                );
            }
            if handler_id.is_some_and(|h| h != c.handler) {
                add("handler pin", "fail", "the handler file changed since apply (an upgrade?); entries pin the old one; run `sudo muzzle apply`".into());
            }
            Some(c)
        }
        Ok(None) => {
            add(
                "compiled.json",
                "warn",
                format!("{} is missing (run `sudo muzzle apply`)", cpath.display()),
            );
            None
        }
        Err(e) => {
            add(
                "compiled.json",
                "fail",
                format!("{e}; the handler refuses to run with it"),
            );
            None
        }
    };

    let profiles = profile_files(app)?;
    let mut ok_profiles = Vec::new();
    for (name, path) in &profiles {
        let check = format!("profile {name}");
        let d = match load_desired(name, path) {
            Ok(d) => d,
            Err(e) => {
                add(&check, "fail", format!("{e:#}"));
                continue;
            }
        };
        let entry = binfmt::entry_name(name);
        let live = binfmt::read_entry(dir, &entry).ok().flatten();
        let in_compiled = comp
            .as_ref()
            .is_some_and(|c| c.lookup(&d.header).is_some_and(|p| *p == d.profile));
        match live {
            None => add(
                &check,
                "fail",
                format!("{entry} isn't registered; run `sudo muzzle apply`"),
            ),
            Some(e) if e.matches(&d.header, &app.handler) && in_compiled => add(
                &check,
                "ok",
                format!("{entry} is live and matches {}", d.profile.binary.display()),
            ),
            Some(e) if e.magic != d.header => add(
                &check,
                "fail",
                format!(
                    "{} changed (an upgrade?) and {entry} no longer matches it, so it runs unsandboxed; run `sudo muzzle apply`",
                    d.profile.binary.display()
                ),
            ),
            Some(e) if !e.enabled => add(&check, "fail", format!("{entry} is disabled")),
            Some(_) if !in_compiled => add(
                &check,
                "fail",
                "compiled.json is out of date; run `sudo muzzle apply`".into(),
            ),
            Some(e) => add(
                &check,
                "fail",
                format!(
                    "{entry} differs from the config (interpreter {}, flags {}); run `sudo muzzle apply`",
                    e.interpreter.display(),
                    e.flags
                ),
            ),
        }
        ok_profiles.push(d);
    }
    for e in binfmt::muzzle_entries(dir).unwrap_or_default() {
        if !profiles.iter().any(|(n, _)| binfmt::entry_name(n) == e) {
            add(
                "entries",
                "warn",
                format!("{e} is live but has no profile; `sudo muzzle apply` removes it"),
            );
        }
    }
    for (i, a) in ok_profiles.iter().enumerate() {
        for b in &ok_profiles[i + 1..] {
            if a.header == b.header {
                add(
                    "collisions",
                    "fail",
                    format!("profiles {} and {} have the same header", a.name, b.name),
                );
            }
        }
    }
    let hits = scan(&ok_profiles);
    if hits.is_empty() {
        if !ok_profiles.is_empty() {
            add(
                "collisions",
                "ok",
                format!(
                    "no other file under {} shares a protected header",
                    SCAN_ROOTS.join(" or ")
                ),
            );
        }
    } else {
        for h in hits {
            let (st, what) = if h.identical {
                ("ok", "an identical copy, sandboxed too")
            } else {
                ("fail", "a different file with the same header")
            };
            add(
                "collisions",
                st,
                format!("{}: {what} (profile {})", h.path.display(), h.profile),
            );
        }
    }

    let failed = f.iter().any(|x| x.status == "fail");
    let text: String = f
        .iter()
        .map(|x| format!("{:<5} {:<20} {}\n", x.status, x.check, x.detail))
        .collect();
    Ok(Report {
        json: json!({ "ok": !failed, "checks": f }),
        text,
        code: u8::from(failed),
    })
}
