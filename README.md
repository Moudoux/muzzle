# muzzle

muzzle makes chosen binaries (first of all `pnpm`) always run inside a
[bubblewrap](https://github.com/containers/bubblewrap) sandbox that can write only the
current project. However the binary is started (from a shell, an IDE, a script, an AI agent,
through a symlink, a copy or a `#!` wrapper), the kernel catches the exec and hands it to
muzzle's handler, which runs it in the sandbox.

## What it protects against, and what it doesn't

muzzle prevents **accidental** unsandboxed runs. It is **not** a security boundary against
code that already runs as you: anything running as your user can get around it on purpose
(see [Known bypasses](#known-bypasses)). Use it so that `pnpm install` in a cloned repository
can't read your SSH keys or write to your home folder by mistake, because you forgot to
type `sandbox pnpm`.

## How it works

```
execve("/usr/bin/pnpm", argv)         the kernel matches pnpm's 64-byte ELF header
 └─ /usr/lib/muzzle/muzzle-handler    binfmt_misc entry, flags TF: argv untouched, binary on fd 3
     ├─ looks the header up in /var/lib/muzzle/compiled.json (root-owned, else it refuses)
     ├─ finds the project: the git top level, else the current directory
     ├─ unshare(user, mount) + an empty binfmt_misc mount, so pnpm inside doesn't loop back
     └─ exec bwrap … --argv0 pnpm -- /proc/self/fd/3 args…
```

Inside the sandbox:

- `/usr` and a few files from `/etc` (DNS, TLS certificates, users) are read-only;
- `$HOME` is an empty tmpfs, apart from the paths the profile lists (for pnpm: its store,
  cache and config);
- the project is read-write, apart from `.git`, which is read-only (a script could plant a
  hook there that runs unsandboxed on your next commit);
- the network is shared; nothing else is (no D-Bus, Wayland, keyring or SSH agent);
- the environment is cleared, apart from the terminal and locale variables.

muzzle refuses to run when the project would be `/` or would contain your home folder, for
example `pnpm` run in `~`.

If anything goes wrong, the handler prints `muzzle: <reason>` and exits with 126. The binary
never runs unsandboxed then. The one exception is pass-through in containers, described
below.

The cost is about 4.6 ms per exec (`pnpm --version`: 8.2 ms natively, 12.8 ms through
muzzle, measured with `just bench`). Every run is also logged to the journal (see
[Audit log](#audit-log)).

## Install

It needs `bubblewrap`, user namespaces, and a kernel whose binfmt_misc supports the `T` and
`F` flags (tested on 7.3.5 and 7.3.6); `muzzle doctor` checks all of them. Installing the
package registers nothing until you add a profile.

Each [release](https://github.com/Moudoux/muzzle/releases) has an Arch package, a Debian
package and `SHA256SUMS`, built by CI from the tag.

**Arch Linux:** `sudo pacman -U muzzle-*-x86_64.pkg.tar.zst`, or from source:

```sh
git clone https://github.com/Moudoux/muzzle.git
cd muzzle/dist/arch && makepkg -si
```

**Debian and Ubuntu (experimental, untested):** `sudo apt install ./muzzle_*_amd64.deb`.
The package works like the Arch one: a dpkg trigger runs `muzzle apply` when a package
changes files under `/usr` or `/opt`, and removing it runs `muzzle uninstall`. Two things may
stop it from working at all:

- The kernel must support binfmt_misc's `T` flag; older distribution kernels may not.
- Ubuntu 23.10 and later restrict unprivileged user namespaces through AppArmor. The package
  installs `/etc/apparmor.d/muzzle`, which lets muzzle's own binaries create one, but bwrap
  (which the handler runs) needs the release's own permission too.

Run `muzzle doctor` after installing.

## Usage

```sh
sudo muzzle add pnpm --binary /usr/bin/pnpm --template pnpm   # writes /etc/muzzle/profiles/pnpm.toml
sudo muzzle apply                                             # registers it
muzzle doctor                                                 # checks everything
```

| Command | Does | Root |
|---|---|---|
| `muzzle add <name> --binary PATH [--template T] [--force]` | writes a profile after the safety checks; doesn't register it | yes |
| `muzzle remove <name>` | deletes the profile (run `apply` next) | yes |
| `muzzle list` | profiles, their binary, header hash and state (live / stale / not applied) | no |
| `muzzle apply [--dry-run] [--if-configured]` | idempotent sync: compiles the profiles, writes `/etc/binfmt.d/muzzle-<name>.conf`, registers new and changed entries, unregisters stale ones | yes |
| `muzzle check` | read-only: exit 0 = in sync, 1 = `apply` needed, 2 = error | no |
| `muzzle doctor` | the kernel (user namespaces, the `T` flag), bwrap, the handler, compiled.json, every profile, header collisions | no |
| `muzzle run <name\|file> [--print] -- CMD…` | runs CMD in that profile's sandbox, or prints the bwrap command line | no |
| `muzzle uninstall` | unregisters every `muzzle-*` entry and deletes the binfmt.d files and compiled.json; keeps the profiles | yes |
| `muzzle log [PROFILE\|BINARY] [ARGS…]` | the audit log: `journalctl SYSLOG_IDENTIFIER=muzzle ARGS…`, optionally only one binary's runs | to see others' runs |

Every command takes `--json` and `--quiet`. Errors exit with 2. muzzle never calls `sudo`
itself.

`apply` touches only its own `muzzle-*` entries. It writes to
`/proc/sys/fs/binfmt_misc/register` directly instead of restarting `systemd-binfmt`, which
would re-register every entry, qemu's included. The `/etc/binfmt.d` files register the
entries again at boot.

### pacman hooks

- After any transaction that installs or upgrades files under `/usr` or `/opt`, muzzle runs
  `muzzle apply --quiet --if-configured`. This re-registers a protected binary whose header
  changed in an upgrade. It also re-registers when muzzle itself was upgraded, because with
  the `F` flag the kernel keeps the old handler file open.
- Before muzzle is removed, `muzzle uninstall` unregisters everything.

## Audit log

Every run of a protected binary goes to the systemd journal, as one entry with
`SYSLOG_IDENTIFIER=muzzle`. This covers runs that were sandboxed, passed through (in a
container) or refused, plus `muzzle run`. The journal belongs to root: you can read the
entries for your own runs, but you can't change or delete them. Root and the `wheel`, `adm`
and `systemd-journal` groups can read everyone's (the default ACLs on `/var/log/journal`).

```sh
muzzle log pnpm                                 # every run of one profile's binary
muzzle log /usr/bin/pnpm --since today          # the same, by path
muzzle log -f                                   # follow
muzzle log --since today MUZZLE_DECISION=refused
muzzle log -o verbose _UID=1000                 # every field, for one user
```

A first argument that isn't an option or a `FIELD=VALUE` match picks a binary. A profile
name matches `MUZZLE_PROFILE`, so runs of copies of its binary are included. A path is
resolved through symlinks and mapped to the profile that protects it. A file that no
profile protects (a copy, say) matches only its own runs (`MUZZLE_BINARY`).

| Field | |
|---|---|
| `MUZZLE_DECISION` | `sandboxed`, `passthrough` or `refused` (priority info, notice, warning) |
| `MUZZLE_SOURCE` | `handler`, or `run` for `muzzle run` |
| `MUZZLE_PROFILE`, `MUZZLE_BINARY` | the profile, and the file actually executed (a copy shows its own path) |
| `MUZZLE_ARGV`, `MUZZLE_ARGC` | the command line, shell-quoted and redacted (below) |
| `MUZZLE_CWD`, `MUZZLE_PROJECT` | where it ran, and the folder the sandbox could write |
| `MUZZLE_HOST` | `1` in the user namespace `apply` ran in, `0` in a container or another sandbox |
| `MUZZLE_REASON` | why it was passed through or refused |
| `_UID`, `_GID`, `_PID` | added by journald from the kernel; the sender can't fake them |

**Secrets.** Before logging, muzzle redacts what looks like a secret in the command line:
values of flags such as `--password`, `--otp` and `--auth-token`, `KEY=VALUE` and
`config set KEY VALUE` where the key looks like `_authToken` or `_password`, credentials in
URLs (`https://user:pass@host`), and well-known token formats (`npm_…`, `ghp_…`,
`github_pat_…`, `glpat-…`). This is a heuristic: a secret in any other form is logged as
it is, so pass tokens through the environment or `.npmrc` rather than the command line. The
environment is never logged. journald normally also records the sender's raw command line
(`_CMDLINE`). With the `T` flag that would be the caller's, so muzzle sends each entry from
a forked child that has blanked its own command line first.

**What it doesn't show.** It records what went through the handler, not everything that ran.
The [known bypasses](#known-bypasses) leave no entry. Anyone can also write to the journal,
so a user can add fake entries (their `_UID` is still theirs). Without a journal socket
(most containers), runs carry on without an entry, and `muzzle doctor` warns about it.
Sending the entry takes no measurable time (`just bench`). If the exec fails after a run was
logged as sandboxed, a second entry records the refusal.

## Profiles

`/etc/muzzle/profiles/<name>.toml`. Every key except `binary` is optional. The defaults
are the same as the original `sandbox` script's, and unknown keys are an error.

```toml
binary = "/usr/bin/pnpm"          # the file whose header is registered

project = "git"                   # "git" (repository top level, else cwd) | "cwd"   default "git"
network = true                    #                                                  default true
git_readonly = true               # <project>/.git read-only                         default true
in_container = "passthrough"      # "passthrough" | "sandbox" | "deny"               default "passthrough"
allow_critical = false            # set by `add --force` for critical packages       default false

[home]                            # $HOME is an empty tmpfs; only these come through  default: none
bind        = ["$XDG_DATA_HOME/pnpm/store", "$XDG_CACHE_HOME/pnpm"]
ro_bind_try = ["$XDG_CONFIG_HOME/pnpm"]
create      = ["$XDG_DATA_HOME/pnpm/store", "$XDG_CACHE_HOME/pnpm"]   # mkdir -p first

[system]                          # /usr, /proc, /dev, tmpfs /tmp and /run are always there
etc         = ["resolv.conf", "hosts", "nsswitch.conf", "passwd", "group",
               "localtime", "ssl", "ca-certificates"]                 # default: this list
ro_bind_try = ["/run/systemd/resolve"]                                # default: this list

[env]                             # cleared; HOME and XDG_{DATA,CACHE,CONFIG}_HOME are always set
pass = ["TERM", "COLORTERM", "LANG", "LC_ALL", "NO_COLOR", "FORCE_COLOR"]   # default: this list
set  = { PATH = "/usr/local/bin:/usr/bin" }   # merged over the default PATH
```

The variables `$HOME`, `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`, `$XDG_CONFIG_HOME` and `$PROJECT`
can be used in `[home]` paths and `env.set` values. An `env.pass` entry is a name or a prefix
ending in `*`: `pass = ["CC_*", "CARGO_TARGET_*"]` passes the per-target toolchain variables
(`CC_aarch64_unknown_linux_gnu`, `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`) a
cross build needs. A bare `*` is refused, and `env.set` wins over a passed variable. A
passed variable can name a program, but not make it visible: a linker outside `/usr` and
the project needs its own `[home]` or `[system]` entry. `$HOME` comes from `/etc/passwd`, not
from the environment. `XDG_*` come from the environment, with the usual defaults. Every
`[home]` path must resolve strictly inside `$HOME`, symlinks included, or the handler
refuses to run.

Templates are in `/usr/share/muzzle/templates/`.

### Safety rails (`add` and `apply`)

- The binary must be an executable ELF regular file, and not setuid or setgid.
- Refused even with `--force`: shells, `login`, `su`, `sudo`, `doas`, `pkexec`, `systemd*`
  and anything under `/usr/lib/systemd`, `ld-linux*`, `bwrap`, `muzzle*`, `env`, `dbus*`,
  `agetty`, `sddm`, `kwin*`, `plasmashell`.
- Refused without `--force` (`allow_critical = true`): binaries owned by `base`, `glibc`,
  `coreutils`, `util-linux`, `shadow`, `systemd`, `bash`, `sudo`, `pacman`, `filesystem` or
  `bubblewrap`.
- **Header collisions**: no other file under `/usr` or `/opt` may share a protected binary's
  64-byte header, because it would be sandboxed too. Byte-identical copies are allowed and
  are reported as notes. Two profiles can't share a header either.

`add` refuses a profile that breaks a rule. `apply` and `check` **skip** it instead, with a
`warning: skipping profile <name>` on stderr (shown with `--quiet` too), and `apply`
unregisters its entry. That binary then runs unsandboxed until the profile is fixed, but the
pacman hook doesn't fail on every transaction just because, say, pnpm was uninstalled.
`doctor` reports a skipped profile as a failure. Header collisions still make `apply` fail
without changing anything.

## Containers and other sandboxes

The `F` flag makes the entry work inside containers too, so a container that ships a
byte-identical pnpm (or bind-mounts the host's) would hit muzzle's handler. The handler
sandboxes only in the user namespace where `apply` ran. Anywhere else (rootless Docker,
BuildKit `RUN` steps, Flatpak, other bwrap sandboxes, AI agents' sandboxes) it follows the
profile's `in_container`:

- `passthrough` (default): runs the binary natively, under the container's own limits, not
  muzzle's. If the container forbids user namespaces (Docker's default seccomp profile), it
  runs the binary through its own ELF loader (`ld.so --argv0 …`).
- `sandbox`: sandboxes it anyway (this fails where user namespaces are blocked).
- `deny`: refuses to run it.

A container usually has no `/var/lib/muzzle/compiled.json` of its own. In that case the
handler passes through, whatever the profile says. On the host, a missing compiled.json
makes the handler refuse to run.

## Known bypasses

These all fit the threat model above:

- `ld.so /usr/bin/pnpm …`: the kernel execs ld.so, which isn't matched.
- `unshare --user --map-root-user --mount` followed by mounting an empty binfmt_misc hides
  the entry on purpose.
- Any other pnpm build (`pnpm self-update`, corepack, `npx pnpm`, versions downloaded by
  `manage-package-manager-versions`) or a modified copy has a different header. One started
  from inside a sandboxed pnpm stays in the sandbox; one started from outside runs
  unsandboxed unless it has its own profile.
- Between pacman replacing a protected binary and the hook running `apply`, the new binary
  isn't matched.
- Pass-through in containers and other sandboxes, see above.
- Root can remove the entry.

None of these leave an entry in the [audit log](#audit-log).

## Side effect: foreign-arch binaries

The sandbox hides all of the system's binfmt_misc entries, not just muzzle's, so qemu's are
hidden too: foreign-architecture binaries can't run inside a muzzled pnpm.

## Side effect: an open descriptor for the binary

The sandboxed process inherits a read-only file descriptor (fd 3, from the kernel's
`AT_EXECFD`) for its own binary: bwrap execs it as `/proc/self/fd/3`, so it can't be
close-on-exec. It gives no access beyond reading a binary the process already runs, but
tools that list open files will show it.

## Cost of the pacman hook

After each transaction that touches `/usr` or `/opt`, the hook runs `muzzle apply`, about
0.17 s. Most of that is the scan for other files with a protected binary's header, which a
newly installed package could add, so the hook doesn't skip it.

## Recovery

If a sandboxed binary breaks something you need, remove the entry:

```sh
echo -1 | sudo tee /proc/sys/fs/binfmt_misc/muzzle-pnpm   # until the next apply or boot
sudo muzzle uninstall                                       # all entries and binfmt.d files
sudo rm /etc/binfmt.d/muzzle-*.conf && reboot               # without muzzle
```

## Building and testing

```sh
just build      # static binaries in target/x86_64-unknown-linux-gnu/release
just test       # unit tests
just ns-test    # end-to-end, unprivileged: a private user namespace with its own binfmt_misc
just bench      # hyperfine: native vs through the handler
just lint
just arch-build # dist/arch/PKGBUILD
just packages   # the Debian package and the Arch one (in Docker) into target/dist
```

CI runs lint, the unit tests and a static release build, and builds both packages, on
every push and pull request. Releases are automatic: when a push to `main` carries a
version in `Cargo.toml` that has no release yet, CI tags `vX.Y.Z` on that commit and
publishes the release with both packages and `SHA256SUMS`. To release, bump `version` in
`Cargo.toml` and `pkgver` in `dist/arch/PKGBUILD` (CI fails if they differ) and push.

`just ns-test` runs without root and changes nothing outside the namespace. It overlays
`/etc` and `/var/lib` there, registers pnpm through `muzzle apply`, and checks every way of
starting pnpm, the sandbox's limits, the fail-closed cases, pass-through (nested bwrap stands
in for a container), upgrades and removal. It needs `pnpm` installed and network access
(`pnpm add`).

## License

MIT
