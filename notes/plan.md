# muzzle: plan (2026-11-26)

Built on the spike results in `spikes.md`. The pieces are a CLI `muzzle`, a static handler
`muzzle-handler`, and declarative profiles. Write it in Rust as one crate.

## How it works

```
execve("/usr/bin/pnpm", argv)         kernel matches the 64-byte header (entry flags T F)
 └─ /usr/lib/muzzle/muzzle-handler    argv unchanged, binary on fd 3 (AT_EXECFD)
     1. check AT_FLAGS has TRANSPARENT_INTERP and AT_EXECFD exists, else exit 126
     2. pread 64 bytes from fd 3, look the header up in /var/lib/muzzle/compiled.json
        (must be root-owned and not group/other-writable, else fail closed)
     3. not in the initial userns (container, other sandbox): pass through, see below
     4. find the project root, build the bwrap argv from the compiled profile
     5. unshare(NEWUSER|NEWNS), map own uid/gid 1:1, setgroups deny,
        mount an empty binfmt_misc on /proc/sys/fs/binfmt_misc (this stops the loop)
     6. exec /usr/bin/bwrap … --argv0 <argv[0]> -- /proc/self/fd/3 argv[1..]
```

**Fail closed:** any error in steps 1–6 prints `muzzle: <reason>` to stderr and exits 126.
The binary never runs unsandboxed, except through the pass-through path below.

**Pass-through** (the user picked this for containers): when `/proc/self/ns/user` isn't the
initial userns (inode 4026531837), try steps 5 + `execv(/proc/self/fd/3)`. If `unshare`
returns EPERM (Docker's default seccomp), exec the binary's own PT_INTERP loader instead:
`ld.so --argv0 <argv0> /proc/self/fd/3 …`. The handler is static, because with `F` it runs
inside containers that may have no host glibc.

**Project root:** walk up from the cwd looking for `.git` (a directory, or a file for
worktrees). That avoids a `git` subprocess and so saves about 2 ms. With no `.git`, use the
cwd. Refuse when the root is `/` or contains `$HOME`, as the `sandbox` script does.

**Identity:** take `$HOME` from `/etc/passwd` for `getuid()`, parsed by hand (static glibc and
NSS don't mix), not from the environment. `XDG_*` comes from the environment with the usual
defaults, but every bind made from it must resolve strictly under `$HOME`, otherwise fail
closed.

Target overhead: under 5 ms on top of the binary's own startup (`pnpm --version` about 15 ms,
compared with 10 ms plain). Check it with `just bench`.

## Profile format: `/etc/muzzle/profiles/<name>.toml`

This is the source of truth; config management can drop these files. Most of it defaults to the mount
set from an existing bwrap wrapper script, so the pnpm profile stays short:

```toml
# /etc/muzzle/profiles/pnpm.toml
binary = "/usr/bin/pnpm"          # the file whose header is registered

project = "git"                   # "git" (top level, else cwd) | "cwd"
network = true
git_readonly = true               # <project>/.git read-only (hooks would run unsandboxed)
in_container = "passthrough"      # "passthrough" | "sandbox" | "deny"

[home]                            # $HOME is a tmpfs; only these come through
bind        = ["$XDG_DATA_HOME/pnpm/store", "$XDG_CACHE_HOME/pnpm"]
ro_bind_try = ["$XDG_CONFIG_HOME/pnpm"]
create      = ["$XDG_DATA_HOME/pnpm/store", "$XDG_CACHE_HOME/pnpm"]   # mkdir -p first

[system]                          # defaults: /usr ro, /bin /lib… symlinks, /proc /dev, tmpfs /tmp /run
etc         = ["resolv.conf", "hosts", "nsswitch.conf", "passwd", "group",
               "localtime", "ssl", "ca-certificates"]                 # ro-bind-try /etc/<x>
ro_bind_try = ["/run/systemd/resolve"]

[env]                             # environment is cleared; HOME, XDG_* are always set
pass = ["TERM", "COLORTERM", "LANG", "LC_ALL", "NO_COLOR", "FORCE_COLOR"]
set  = { PATH = "/usr/local/bin:/usr/bin" }
```

Variables: `$HOME`, `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`, `$XDG_CONFIG_HOME`, `$PROJECT`. Other
`$` names are an error at `apply`. Unknown keys are an error too (`deny_unknown_fields`).
Templates ship in `/usr/share/muzzle/templates/` (`pnpm.toml` first), and
`muzzle add --template pnpm` copies one.

`apply` compiles all profiles into `/var/lib/muzzle/compiled.json`: header (hex) → profile
name, with the resolved, validated profile. The handler reads only that file, so it needs no
TOML parser and doesn't have to validate anything at exec time.

## CLI

Writing commands need root: `muzzle` never calls sudo itself. The user or config management
runs `sudo muzzle apply`. Every command has `--json`, and `--root DIR` (a path prefix, for tests).

| Command | Does | Root |
|---|---|---|
| `muzzle add <name> --binary PATH [--template T] [--force]` | write a profile after the safety checks; doesn't register | yes |
| `muzzle remove <name>` | delete the profile | yes |
| `muzzle list` | profiles with their binary, header hash, live/stale state | no |
| `muzzle apply [--dry-run]` | idempotent sync: compile, write `/etc/binfmt.d/muzzle-<name>.conf`, unregister stale `muzzle-*` entries, register through `systemd-binfmt <file>`; removed profiles get unregistered | yes |
| `muzzle check` | read-only: exit 0 = in sync, 1 = `apply` needed, 2 = error (for a config-management guard) | no |
| `muzzle doctor` | live entry vs config, header still matches the binary, collisions, F-pinned handler stale after an upgrade, `T` supported, bwrap present, userns allowed, compiled.json permissions | no |
| `muzzle run <name> [--print] -- CMD…` | run CMD in that profile's sandbox, or print the bwrap argv; unprivileged, for testing | no |
| `muzzle uninstall` | unregister and delete all `muzzle-*` binfmt.d files (pacman removal hook); keeps profiles | yes |

The entry name is `muzzle-<name>`. The register line is
`:muzzle-<name>:M:0:<\x.. 64 bytes>::/usr/lib/muzzle/muzzle-handler:TF`.

`apply` reloads only its own files: `systemctl restart systemd-binfmt` re-registers everything
(qemu included), and `apply` mustn't touch other entries.

### Safety rails (in `add` and `apply`)

- The binary must be an ELF regular file. Refuse setuid/setgid.
- **Denylist** (refused even with `--force`): shells (`sh bash zsh dash fish`), `login su sudo
  doas pkexec`, `systemd*` and anything under `/usr/lib/systemd`, `ld-linux*`, `bwrap`,
  `muzzle*`, `env`, `dbus*`, `agetty`, `sddm`, `kwin*`, `plasmashell`.
- **Looks critical**: refuse without `--force` when `pacman -Qo` says the file is owned by
  `base`, `glibc`, `coreutils`, `util-linux`, `shadow`, `systemd`, `bash`, `sudo`, `pacman`,
  `filesystem` or `bubblewrap`.
- **Header collision**: no other ELF in `/usr` or `/opt` may share the 64-byte header. `add`
  does the full scan (about 100k files × 64 bytes, roughly a second). `apply` re-checks
  against a cache keyed by the files' mtimes. Two profiles with the same header is an error.

### pacman hooks (`/usr/share/libalpm/hooks/`)

- `muzzle.hook`, PostTransaction, Install/Upgrade, Target `usr/*` and `opt/*`:
  `muzzle apply --quiet --if-configured`. This re-registers when a protected binary's header
  changed, and refreshes the F-pinned handler when muzzle itself upgrades.
- `muzzle-remove.hook`, PreTransaction, Remove, Target `muzzle`: `muzzle uninstall`.
- Known gap: between pacman replacing pnpm and the hook running, the new pnpm is unmatched.
  Document it.

## Crate layout

```
Cargo.toml                 one crate, edition 2024; bins: muzzle, muzzle-handler
.cargo/config.toml         x86_64-unknown-linux-gnu: -C target-feature=+crt-static (static glibc;
                           avoids installing the musl target)
src/lib.rs                 shared modules:
  elf.rs                   header read, PT_INTERP, ELF checks
  profile.rs               TOML model (serde, deny_unknown_fields), variable expansion
  compiled.rs              compiled.json model (the handler ↔ apply contract)
  sandbox.rs               bwrap argv builder (used by the handler AND `muzzle run`)
  binfmt.rs                register lines, /proc/sys/fs/binfmt_misc parsing
  ns.rs                    unshare, uid/gid maps, empty binfmt_misc mount, initial-userns test
src/main.rs                CLI (clap derive, anyhow)
src/bin/muzzle-handler.rs  handler: libc + serde_json only, no clap/anyhow
templates/pnpm.toml
dist/arch/PKGBUILD, dist/arch/muzzle.hook, dist/arch/muzzle-remove.hook
justfile                   build, test, ns-test, bench, lint
```

Dependencies: `clap`, `anyhow`, `serde`, `toml`, `serde_json`, `libc`, `sha2`;
`tempfile` for development.

## Testing

- Unit: argv builder (snapshot of the pnpm profile), register-line encoding (bytes like `:`
  and `\` escaped as `\x..`), project-root walk, variable expansion and the under-`$HOME` rule,
  denylist.
- **Namespace tests** (`just ns-test`, unprivileged, as in the spikes): `unshare --user
  --map-root-user --mount`, mount a private binfmt_misc, bind-mount a test
  `/var/lib/muzzle` and `/etc/muzzle` over the real paths in the private mount ns, register
  with `TF`, then run the spike matrix (pnpm, full path, pn, pnpx, copy, symlink, nested pnpm,
  write-outside-project denied, container pass-through via a nested bwrap). The handler has
  no path overrides, so tests bind-mount over the real paths and don't need an env hook an
  attacker could use.
- `just bench`: hyperfine, plain vs handler.
- System-wide: only after the user approves, ideally in a VM first.

## Packaging (`dist/arch/PKGBUILD`)

`pkgname=muzzle`, `arch=(x86_64)`, `depends=(bubblewrap)` (static binaries, so no glibc
runtime dependency), `makedepends=(cargo)`, `options=(!lto)`. Installs:

- `/usr/bin/muzzle` and `/usr/lib/muzzle/muzzle-handler` (0755)
- the hooks, `/usr/share/muzzle/templates/*.toml`, README and LICENSE

Installing the package registers nothing. Config management can install it, drop
`/etc/muzzle/profiles/pnpm.toml`, and run `muzzle apply` guarded by `muzzle check`.

## README must say

- The threat model, plainly: it prevents accidents, it is not a security boundary against
  your own user.
- The known bypasses: ld.so, `unshare` + empty mount, other builds, the window during an
  upgrade, and pass-through in containers and other sandboxes (including AI-agent bwrap
  sandboxes: pnpm runs under *their* limits there, not muzzle's).
- Inside the sandbox, the system's binfmt entries (qemu) are hidden.
- Recovery: `echo -1 | sudo tee /proc/sys/fs/binfmt_misc/muzzle-<name>`, or
  `sudo muzzle uninstall`, or delete `/etc/binfmt.d/muzzle-*.conf` and reboot.

## Changes while building (2026-11-27)

What changed from the plan above, and why:

- **`host_userns` in compiled.json.** The handler compares `/proc/self/ns/user` with the
  inode `apply` recorded, not with the constant 4026531837. On a real system they're the same
  value. In `ns-test`, `apply` runs in U1, so the sandboxing path can be tested there. The
  order also changed: if compiled.json is **missing** outside the initial userns (a
  container with no muzzle state), the handler passes through; in the initial userns it
  fails closed. If compiled.json **exists** but is invalid or insecure, the handler always
  fails closed.
- **Registration writes `register` directly** instead of running `systemd-binfmt <file>`.
  It has the same effect, has fewer moving parts, and works in the test namespace. The
  binfmt.d files still re-register at boot. Whether `systemd-binfmt` accepts `TF` there is
  still unverified.
- **Handler re-pin**: compiled.json records the handler's `FileId` (dev, ino, size,
  mtime). When the file on disk differs, `apply` unregisters and re-registers the entries.
- **No scan cache.** Only files at least `e_shoff + e_shnum × e_shentsize` bytes long are
  opened, and the walk is parallel. That takes 0.16 s for `doctor` on 347k files, against
  0.71 s single-threaded. Byte-identical copies are reported as notes and sandboxed too;
  only different contents with the same header are errors.
- **`allow_critical = true`** profile key: `add --force` writes it, so that `apply` (which
  config management runs on profiles it drops directly) can repeat the critical-package check.
  `--force` also allows overwriting an existing profile.
- **`env.set` merges** over the default `PATH`. `HOME` and `XDG_*` can't be set.
- **Global `--handler PATH`**, for tests. `--root` prefixes config and state paths only;
  live entries are always the kernel's.
- **Exit codes**: errors are 2 for every command; `check` gives 1 = apply needed, and
  `doctor` gives 1 = a check failed.
- **Packaging**: `.cargo/config.toml` sets `build.target`, so outputs go to
  `target/x86_64-unknown-linux-gnu/`, and crt-static doesn't reach the proc macros. The
  PKGBUILD appends crt-static to makepkg's `RUSTFLAGS`, which would otherwise replace the
  config's, and `check()` fails if either binary has a PT_INTERP.

## Audit log and release packages (2026-11-28)

- **Audit log in the journal**, not a file in `/var/log`. The handler runs as the caller,
  unprivileged: a file it can append to is one that user can also rewrite. journald adds
  `_UID`/`_GID`/`_PID` from the kernel and keeps the files root-owned. One entry per run
  (`src/audit.rs`), sent to `/run/systemd/journal/socket` in the native format, with
  `MUZZLE_*` fields; `muzzle log` wraps `journalctl SYSLOG_IDENTIFIER=muzzle`. Decisions:
  `sandboxed` (logged after the loop guard, right before exec), `passthrough` (with the
  reason), `refused` (any error, from `main`, with whatever was known). `muzzle run` logs its
  sandboxed runs (`MUZZLE_SOURCE=run`). No socket or any error: the entry is dropped and the
  run goes on. No path override (the caller controls the environment).
- **Secrets** (the user chose this, 2026-11-28): the command line is redacted
  heuristically (secret-named flags and keys, `config set KEY VALUE`, URL credentials,
  known token prefixes). journald would also record the sender's raw `/proc/PID/cmdline`
  as `_CMDLINE`, which with `T` is the caller's, so the entry is sent from a forked child
  that first blanks its own argv memory. argc/argv come from an `.init_array` function, as
  std does. The child exits at once, so journald usually records no `_CMDLINE`/`_EXE` at
  all; `_COMM` is the process name (`pnpm`, or the thread name in tests).
- **Cost**: not measurable with `just bench` (13.9 ± 0.4 ms against 14.0 ± 0.7 ms before,
  same session; the machine measured about 0.5 ms slower than on 2026-11-27 for both).
- **Debian/Ubuntu package** (`dist/deb/build.sh`, plain `dpkg-deb`), marked experimental:
  a dpkg file trigger on `/usr` and `/opt` instead of the pacman hook, `prerm` runs
  `uninstall`, maintainer scripts only warn on failure (a failing one leaves dpkg stuck).
  It ships `/etc/apparmor.d/muzzle` (flags=unconfined plus `userns`) for Ubuntu's
  user-namespace restriction, covering `/usr/bin/muzzle` (doctor's probe, `run`) and the
  handler. `owner_packages` falls back to `dpkg-query -S`, and the critical list has the
  Debian names. Reproducible (SOURCE_DATE_EPOCH from the last commit).
- **CI releases**: `ci.yml` builds the deb in the `check` job and the Arch package in an
  `archlinux:base-devel` container (`dist/arch/docker-build.sh`). Cargo.toml and the
  PKGBUILD must agree on the version. On a push to main whose version has no release yet,
  a separate `release` job (the only one with `contents: write`, running no project code,
  serialized by a concurrency group) tags `vX.Y.Z` on that commit and publishes both
  packages and `SHA256SUMS` with `gh release create --target`. The user chose this over
  tagging by hand (2026-11-28). A tag made with GITHUB_TOKEN starts no workflow run, so
  there is no loop; tags pushed by hand don't trigger anything either.

## `muzzle log` for one binary (2026-11-29)

- `muzzle log TARGET [ARGS…]`: a first argument that isn't an option, `+` or a
  `FIELD=VALUE` match names a binary. A word is a profile name (`MUZZLE_PROFILE=`, so
  copies of the binary are included); a path (it has a `/`) is canonicalized and mapped
  to the profile whose `binary` canonicalizes to the same file, else it matches
  `MUZZLE_BINARY=` for that file only. A name with no profile file still filters (past
  runs of a removed profile) with a note on stderr. Parsing is `audit::log_target`; the
  lookup only parses the profiles' TOML, so it works when the binary is gone.

## `env.pass` prefixes (2026-12-10)

- An `env.pass` entry may end in `*`: it passes every set, non-empty variable whose name
  starts with the prefix (`profile::pass_matches`), so a profile can pass the per-target
  `CC_<triple>`, `CARGO_TARGET_<TRIPLE>_LINKER` and similar for cross builds. The prefix
  must be a valid name; a bare `*` is refused. Names muzzle always sets (`HOME`, `XDG_*`)
  never match, and are refused as exact entries. The handler now reads the whole
  environment (`sandbox::context` takes it as a slice); matches of one entry are sorted by
  name and each name is passed once. No change to compiled.json's format. `just bench`
  shows no difference.
- Not done: binding the paths a project's `.cargo/config.toml` names. The project is
  writable from inside the sandbox, so sandboxed code could name `~/.ssh` there and read it
  on the next run; and the handler would parse TOML on every exec. A cross toolchain goes in
  a `[home] ro_bind_try` entry of the profile, or inside the project.
