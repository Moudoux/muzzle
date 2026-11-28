# Status (2026-11-28)

`CLAUDE.md` has the decisions, what's ruled out and the rules; `notes/plan.md` has the
design (and, at the end, what changed while building); `notes/spikes.md` has the
measurements behind it.

## State

- Implemented: every command in the plan (`add remove list apply check doctor run
  uninstall`), the static handler, `dist/arch/PKGBUILD` and both pacman hooks, README.
- Added 2026-11-28 (uncommitted until the user commits it): the audit log (`src/audit.rs`,
  `muzzle log`, a doctor check), the Debian package (`dist/deb/`), the dockerized Arch
  build (`dist/arch/docker-build.sh`), and CI that builds both and publishes a release
  when a push to main has a new version. See plan.md, "Audit log and release packages".
  v0.1.0 was tagged by hand on 2026-11-28, before releases became automatic.
- Tests, all passing:
  - `just test`: 26 unit tests, plus an ignored one that sends a real journal entry
    (`audit::tests::journal_roundtrip`; run the test binary directly where cargo is
    sandboxed, since the sandbox hides `/run`). It passed on 2026-11-28: journald kept the
    redacted `MUZZLE_ARGV` and recorded no `_CMDLINE`.
  - `just ns-test`: 80 end-to-end checks, unprivileged. The audit checks bind a scratch
    directory over `/run/systemd/journal` and read what a `socat` listener received. Also passes against the
    makepkg-built binaries (`tests/ns-test.sh test dist/arch/src/target/x86_64-unknown-linux-gnu/release`).
  - `just lint`: clippy `-D warnings`, rustfmt, shellcheck, shfmt.
  - `just arch-build`: builds `dist/arch/muzzle-0.1.0-1-x86_64.pkg.tar.zst`; `check()`
    fails if either binary has a PT_INTERP.
- Numbers: `pnpm --version` takes 8.2 ms natively and 12.8 ms through muzzle (`just bench`,
  +4.6 ms; the target was under 5 ms). `doctor`, including the collision scan of 347k files,
  takes 0.16 s (it was 0.71 s single-threaded). `pacman -Qqo` costs 66 ms of that.
- The system-wide test below passed on an Arch Linux machine (kernel 7.3.6, pnpm 12.23.0).

## System-wide test (2026-11-27, passed)

Setup, as root: install the package (`pacman -U` of the `just arch-build` output), then
`muzzle add pnpm --binary /usr/bin/pnpm --template pnpm` and `muzzle apply`. That wrote
compiled.json and the binfmt.d conf and registered `muzzle-pnpm`; the kernel lists the
flags as `OFT`. Everything after that ran unprivileged:

- `muzzle doctor`: all ok, rc 0. `muzzle check`: in sync, rc 0.
- In a git project: `pnpm --version` works. `pnpm run` gets a tmpfs `$HOME`: a write to it
  succeeds but never reaches the real home (checked from outside). Only the project, the
  pnpm store and cache are writable; `.git` is read-only. `exec -a weird` and a full copy
  elsewhere are sandboxed too.
- In `~`: refused, rc 126 ("contains your home folder").
- `pnpm --version` through muzzle: 12.5 ms ± 0.4 (hyperfine).
- Rootless Docker, `archlinux:latest`, host `/usr/bin/pnpm` bind-mounted (the container's
  user namespace isn't the host's): passes through. Default seccomp goes through
  `ld-linux-x86-64.so.2`; `seccomp=unconfined` runs `/usr/bin/pnpm` directly.
- `docker build` (rootless buildx builder, a byte-identical pnpm copied in): `RUN pnpm`
  passes through via `ld-linux-x86-64.so.2`, since buildkit's seccomp blocks nested user
  namespaces.
- OpenSnitch still sees the sandboxed process as `/usr/bin/pnpm`, so a rule on
  `process.path` keeps matching (`pnpm view` reached the registry).
- Reboot: `systemd-binfmt` re-registered `muzzle-pnpm` from `/etc/binfmt.d` with `TF`
  (shown as `OFT`); doctor ok, still sandboxed.
- Pacman hook and re-pin: a rebuilt package reinstalled with `pacman -U` (same version; a
  reinstall still triggers the hook). The hook rewrote compiled.json with the new handler
  inode; doctor shows no "handler pin" failure, check in sync, pnpm sandboxed. Which file
  the kernel's `F` entry holds open isn't observable; the evidence is that `apply` records
  the new FileId in the same run that re-registers.
- Fail closed: with compiled.json moved away, `pnpm --version` and `/usr/bin/pnpm` exit 126
  ("compiled.json is missing; run `sudo muzzle apply`"); doctor warns and fails the profile.

Recovery if something goes wrong: `echo -1 | sudo tee /proc/sys/fs/binfmt_misc/muzzle-pnpm`
(until the next apply or boot), or `sudo muzzle uninstall`.

## How ns-test works (if it breaks)

The script re-execs itself in `unshare --user --map-root-user --mount` (U1). It overlays
`/etc` and `/var/lib` so it can create `/etc/muzzle` and `/var/lib/muzzle`, and bind-mounts
scratch copies over `/etc/passwd` (uid 0's home becomes `target/ns-test/home`) and
`/etc/binfmt.d`. Overlay copy-up of existing files fails, because the real root's files are
unmapped in U1. It mounts a private binfmt_misc and runs `muzzle --handler <built handler>
apply`. Nested `bwrap --unshare-user --dev-bind / /` stands in for a container, and
`--disable-userns` stands in for Docker's seccomp (the ld.so fallback). The XDG_* variables
are unset, because the caller's real values point outside the scratch home.

## Debian package: what was and wasn't tested (2026-11-28)

In a `debian:trixie-slim` container (rootless Docker): `apt install` of the deb, the
trigger firing when another package was installed (`apply` failed there for lack of
binfmt_misc and only warned, as intended), the critical-package check through dpkg,
`doctor`, `apt remove`, lintian (only `initial-upload-closes-no-bugs`, which matters only
for Debian's archive). Two builds gave the same hash. **Not tested**: a real Debian or Ubuntu
machine, whether their kernels have the `T` flag, and the AppArmor profile on Ubuntu
23.10+, where bwrap may also need permission from the release's own bwrap profile.

## Known limits (documented in the README, kept on purpose; see CLAUDE.md, "Ruled out")

- The hook runs `apply` (about 0.17 s, mostly the collision scan) after every transaction
  touching `/usr` or `/opt`.
- The sandbox hides qemu's entries too, so foreign-arch binaries don't run inside it.
- The binary's fd (AT_EXECFD, fd 3) stays open, read-only, in the sandboxed process.
- The audit log redacts secrets heuristically, can't see the known bypasses, and accepts
  fake entries from anyone (with their own `_UID`).
