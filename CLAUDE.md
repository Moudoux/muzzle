# muzzle

A tool that forces chosen binaries (first: pnpm) to always run inside a bubblewrap sandbox that
can only write the current project, using kernel binfmt_misc to catch every exec. It's written
in Rust: one crate with a CLI and a small static handler, packaged with `dist/arch/PKGBUILD`.
Public repo: https://github.com/Moudoux/muzzle (MIT).

`CLAUDE.local.md` (gitignored, may be absent) has notes specific to the maintainer's machines.

## Threat model

Stops *accidental* unsandboxed runs (the user, IDEs, scripts, AI agents). It is not a defence
against code already running as the user. Say so plainly; don't oversell it.

## Current state (2026-11-28)

- The crate is written and every command in `notes/plan.md` is implemented: handler, `run`,
  `add`, `remove`, `list`, `apply`, `check`, `doctor`, `uninstall`, plus `log` (the audit
  log, 2026-11-28; `muzzle log PROFILE|BINARY` filters to one binary, 2026-11-29). `env.pass` entries may be
  prefixes ending in `*` (2026-12-10, for cross-build variables like `CC_<triple>`). The PKGBUILD and pacman hooks are in `dist/arch/`, the experimental
  Debian package in `dist/deb/`, plus a README.
- Tests: `just test` (29 unit tests), `just ns-test` (90 end-to-end checks, unprivileged, in
  a user namespace with overlays on `/etc` and `/var/lib`; see `tests/ns-test.sh`),
  `just lint` (clippy `-D warnings`, rustfmt, shellcheck, shfmt). All pass. `just arch-build`
  builds the package, and its `check()` refuses a dynamically linked handler.
- CI (`.github/workflows/ci.yml`, Ubuntu 24.04): `just lint`, `just test`, a release build
  that must be static, the deb (`just deb`) and the Arch package (`dist/arch/docker-build.sh`,
  in `archlinux:base-devel`). Cargo.toml and the PKGBUILD must agree on the version. A push
  to main with a version that has no release yet makes the `release` job (the only one
  with `contents: write`) tag `vX.Y.Z` and publish both packages and `SHA256SUMS`: to
  release, bump the version and push. No ns-test there (no `T` flag or binfmt_misc in a
  userns on the runners). Run `actionlint` after changing it. The v0.1.0 release
  (2026-11-28, tagged by hand) built and published both packages on GitHub.
- `just bench`: `pnpm --version` takes 8.2 ms natively and 12.8 ms through muzzle (+4.6 ms;
  the target was under 5 ms).
- The system-wide test passed on a live Arch system (2026-11-27): doctor/check, the sandbox
  in a project and the refusal in `~`, Docker pass-through with and without seccomp,
  re-registration at boot, the pacman hook and handler re-pin, and fail-closed on a missing
  compiled.json. Results are in `notes/status.md`.

## Decisions (from the spikes)

- Use the `T` flag (available on 7.3.5): argv untouched, binary as AT_EXECFD (fd 3).
- Because `T` keeps the caller's argv, the handler identifies the profile by **reading the
  64-byte header from the fd** and looking it up in an index written by `apply`. It does not
  use argv[0] or per-profile symlinks.
- Loop prevention: the handler does `unshare(NEWUSER|NEWNS)`, maps its own uid/gid, mounts an
  empty binfmt_misc on `/proc/sys/fs/binfmt_misc`, then execs bwrap, which runs
  `/proc/self/fd/3` with `--argv0`.
- The handler builds the bwrap argv itself (no bash or git subprocess): about 0.5 ms of handler
  cost plus about 4 ms for bwrap.
- Register with `TF`. In a non-initial userns (containers, other sandboxes) the handler
  **passes through** (user's choice): it tries userns + empty mount, and on EPERM (Docker
  seccomp) execs the binary's PT_INTERP ld.so with `--argv0`.
- The handler is static (static glibc via `+crt-static`), because with `F` it runs inside
  containers.

## Decisions (from the implementation; also in notes/plan.md, "Changes while building")

- `compiled.json` records `host_userns`, the userns inode `apply` ran in. The handler
  sandboxes only there, which is what lets `ns-test` exercise the real path. A missing
  compiled.json passes through outside the initial userns (containers have none), and fails
  closed in it. A compiled.json that exists but is invalid or insecure always fails closed.
- `apply` writes `/proc/sys/fs/binfmt_misc/register` directly, not through `systemd-binfmt`.
  The binfmt.d files are for boot.
- The handler's re-pin after an upgrade: compiled.json records the handler's
  dev/ino/size/mtime, and `apply` re-registers when the file on disk differs.
- The collision scan reads only files at least as big as the header's section-table end
  (`elf::min_size`), and walks `/usr` and `/opt` with up to 8 threads: 0.16 s for
  `doctor`, so there's no mtime cache. Byte-identical copies are notes, not errors.
- `--handler PATH` (global) points entries at a test handler; the handler itself has no
  path overrides.
- The handler is `#![no_main]`, so Rust's runtime doesn't set SIGPIPE to ignored and leak it
  into the binary. Because of that its bin target has `test = false`.
- `doctor`'s kernel probe maps itself to uid 0 in a throwaway userns: the instance's
  `register` file belongs to uid 0.
- `apply` and `check` skip a profile that fails to load (binary gone, critical, bad TOML),
  warn on stderr (even with `-q`), and unregister its entry (reason "invalid profile");
  `doctor` fails on it. Header collisions still abort without changing anything. (The user
  chose this on 2026-11-27, so the hook doesn't error forever if pnpm is uninstalled.)

- Audit log (2026-11-28, user's choices): one journal entry per run through the native
  socket, never a file (`src/audit.rs`). The command line is redacted heuristically, and the
  entry is sent from a forked child that blanked its own argv first, so journald's
  `_CMDLINE` can't carry the caller's raw argv. Logging failures never stop a run. No path
  override for the socket. Not measurable in `just bench`.
- The deb is experimental and untested on real Debian/Ubuntu (the `T` flag on their
  kernels, the AppArmor profile on Ubuntu 23.10+). It uses a dpkg trigger in place of the
  pacman hook, and its maintainer scripts only warn on failure.
- On this maintainer's machine cargo itself may run muzzled, with `/run` hidden; tests that
  need the real journal must run the test binary directly.

## Ruled out

- Patching a marker into the ELF padding (breaks pacman integrity, undone by upgrades).
- Running an unmatched copy to avoid the loop (55 MB per exec).
- Per-profile handler symlinks to pick the profile (argv[0] isn't the handler's with `T`).
- `L` flag (the docs say it's not an enforcement mechanism; ELF PT_INTERP only).
- Skipping bwrap and doing the mounts in the handler (saves about 3–4 ms; not worth giving up
  bwrap's audited setup).
- An mtime cache for the collision scan (the parallel stat-only scan is fast enough).
- Narrowing the pacman hook or skipping the collision scan in it: a new package could add a
  file with a protected header; the hook costs about 0.17 s (README, "Cost of the pacman hook").
- Re-registering qemu's entries inside the sandbox: the handler would have to map itself to
  uid 0 to write the private instance's `register`, for a rare need. Documented instead.
- Closing fd 3 (AT_EXECFD) in the sandboxed process: bwrap execs `/proc/self/fd/3`, so it
  can't be close-on-exec. Documented in the README.
- An audit log file under `/var/log` written by the handler: it runs as the caller, so the
  caller could rewrite it. Logging argv unredacted (the user chose redaction). Sending the
  entry from the handler itself: journald would read the raw argv as `_CMDLINE`, before
  or after the exec into bwrap. An environment override for the socket path, for tests:
  ns-test binds a scratch directory over `/run/systemd/journal` instead.
- Binding the paths a project's `.cargo/config.toml` (or any project file) names: the
  project is writable from inside the sandbox, so sandboxed code could widen its own next
  sandbox (name `~/.ssh`, read it next run). Extra paths come only from root-owned profiles.
  A bare `*` in `env.pass` (it would undo the cleared environment).
- Overlay copy-up to fake `/etc/passwd` and `/etc/binfmt.d` in ns-test: existing lower
  files keep the real root's unmapped ownership, so the test bind-mounts copies over them.
  The same goes for `/etc/muzzle` and `/var/lib/muzzle` once muzzle is installed on the
  host: ns-test binds empty scratch directories over them.

## Open questions

- None blocking. Verified live on 2026-11-27, and not testable in ns-test: fail closed on a
  missing compiled.json, `systemd-binfmt` accepting `TF` at boot, the pacman hook, a real
  `docker build` (passes through via ld.so).

## Rules

- Never run privileged commands (sudo, su, pkexec, doas) from an agent session; give the
  maintainer the exact command. Ask before registering anything system-wide; prefer a user
  namespace (`just ns-test`) or a VM.
- Never read secrets. Don't commit or push unless asked.
- Run `just lint` and `just ns-test` after changes; `shellcheck` and `shfmt` on shell scripts.
- Keep this file and `notes/` current: state, decisions, what's ruled out. Keep personal paths
  and machine-specific state out of tracked files (they go in `CLAUDE.local.md`).
