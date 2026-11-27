# Spikes (2026-11-26)

Machine: Arch, kernel 7.3.5-arch1-1 (`CONFIG_BINFMT_MISC=y`, `CONFIG_BINFMT_MISC_BPF=y`),
bubblewrap 0.13.1, pnpm 12.23.0 (`/usr/bin/pnpm`, 55 421 112 bytes, dynamically linked PIE).

Everything below ran **unprivileged**: `unshare --user --map-root-user --mount`, then
`mount -t binfmt_misc none <dir>` and registering through `<dir>/register`. Nothing was
registered system-wide. The namespace (called U1 below) stands in for the system: entries in
it apply to every exec in U1 and its child namespaces, just as entries in the initial instance
apply to the whole machine.

Sources are in `spike-src/`: `h.c` is a reporting handler, `h2.c` a prototype sandboxing
handler and `tiny.c` an empty static binary. The `s*.sh` files are the scripts as run, with the
scratch directory replaced by `$S`. They're records, not polished scripts (they came from
heredocs, so shellcheck flags quoting in them).

pnpm's 64-byte header (sha256 `d34a9d1a…bd405c`):

```
7f454c46 02010100 00000000 00000000 03003e00 01000000 40d66f00 00000000
40000000 00000000 789d4d03 00000000 00000000 40003800 0e004000 2d002c00
```

## 0. Can an unprivileged user namespace have its own binfmt_misc? **Yes.**

On 7.3.5 the mount succeeds in a fresh userns and shows an empty instance (`register`,
`status` = enabled, no entries). Entries registered there take effect for every exec in that
namespace and its children (spikes 2–3).

## 1. Does a binfmt_misc entry beat the native ELF loader? **Yes.**

A magic-only entry (`M`, offset 0, the 64-byte header, no mask) on an ordinary x86-64 ELF is
used every time. `/usr/bin/true` (a different header) still runs natively. I couldn't read the
source because the kernel headers/source aren't installed. From memory, `binfmt_misc` registers
with `insert_binfmt()` (head of the formats list) while ELF uses `register_binfmt()` (tail),
which fits the result. Treat that source detail as unverified. The test result is what counts.

## 2. Does a header-only match catch every way of starting pnpm? **Yes, except ld.so.**

| Started as | Caught |
|---|---|
| `pnpm --version` (PATH) | yes |
| `/usr/bin/pnpm --version` | yes |
| `pn --version` (symlink) | yes, handler sees `/usr/bin/pn` |
| `pnpx --version` (`#!/bin/sh` → `exec /usr/bin/pnpm dlx`) | yes |
| full copy in a temp dir | yes |
| symlink with another name | yes |
| `cd /usr/bin && ./pn` (relative) | yes, handler sees `./pn` |
| `exec -a weird /usr/bin/pnpm` | yes |
| `/usr/lib/ld-linux-x86-64.so.2 /usr/bin/pnpm` | **no**: the kernel execs ld.so, which mmaps pnpm |
| `/usr/bin/true` (control) | no (correct) |

Not caught by design: any *other* pnpm build (`pnpm self-update`, corepack, `npx pnpm`,
versions downloaded by `manage-package-manager-versions`). Each has a different header. Those
started *from inside* a sandboxed pnpm stay inside it (spike 3). Started from outside, they run
unsandboxed unless they get their own profile.

## 3. Does an empty binfmt_misc instance in the sandbox's userns stop the loop? **Yes.**

All of these ran in U1, which has the pnpm entry:

| Case | Result |
|---|---|
| a) child userns, no binfmt_misc mount | handler runs (child **inherits** parent entries) |
| b) child userns + empty binfmt_misc mount | `12.23.0` (native, entries hidden) |
| c) plain `bwrap --unshare-user` | handler runs, so **bwrap alone would loop** |
| d) child userns + empty mount, then bwrap inside it | `12.23.0` (native) |
| e) child userns + empty mount, then `umount` | `12.23.0`: hiding **persists** after umount |
| f) handler re-execs the path with no namespace | loops (stopped by a depth counter at 4) |

The lookup walks from the current user namespace up to the first one that has an instance, so
a mounted empty instance shadows all ancestors. The instance belongs to the userns, not the
mount, so the handler can mount it over `/proc/sys/fs/binfmt_misc` in its private mount
namespace and forget about it.

Cheapest loop-free path (prototype `h2.c`): `unshare(CLONE_NEWUSER|CLONE_NEWNS)`, map own
uid/gid 1:1, `setgroups deny`, mount binfmt_misc on `/proc/sys/fs/binfmt_misc`, exec bwrap.
bwrap's own userns is a child of ours, so it sees the empty instance. Running an unmatched copy
is ruled out (55 MB per exec).

Side effect: the sandbox also loses the system's **qemu** entries. Foreign-arch binaries can't
run inside a pnpm sandbox. The handler could re-register chosen entries into the private
instance if that's ever needed.

## 4. `T` flag and AT_EXECFD on 7.3.5: **available.** pnpm works through the handler: **yes.**

What the handler receives, for `cd /usr/bin && ./pn --version`:

| Flags | handler argv | AT_EXECFD | AT_FLAGS | handler's /proc/self/exe |
|---|---|---|---|---|
| (none) | `[h] [./pn] [--version]` | – | 0 | handler |
| `P` | `[h] [./pn] [./pn] [--version]` | – | 0x1 | handler |
| `O` | `[h] [./pn] [--version]` | 3 | 0 | handler |
| `PO` | `[h] [./pn] [./pn] [--version]` | 3 | 0x1 | handler |
| **`T`** | **`[./pn] [--version]`** (unchanged) | **3** | **0x2** | **/usr/bin/pnpm** |
| `TF` | same as `T` | 3 | 0x2 | /usr/bin/pnpm |
| `TP` | rejected at registration (as documented) | | | |

Consequences for the design:

- With `T`, argv is exactly the caller's, so **`argv[0]` can't be used to pick the profile**.
  The brief's per-profile-symlink idea doesn't work with `T`. The handler should `pread` the
  64-byte header from the fd and look it up in an index that `apply` writes. That also proves
  which file matched.
- The binary comes in as fd 3, which isn't close-on-exec. bwrap passes it through, so the
  sandbox runs `/proc/self/fd/3`. That works even for a copy that isn't mounted inside the
  sandbox (the temp-dir copy ran fine while the sandbox had a tmpfs `/tmp`). bwrap's `--argv0`
  can restore the original argv[0].

pnpm through the prototype (T entry → `h2` → existing `sandbox` script → bwrap →
`/proc/self/fd/3`), in a scratch project: `--version` ok, `init` ok, `run` of a script ok
(writes to `$HOME` landed in the tmpfs; the real `~/.spike-escape` doesn't exist; `/usr` is
read-only; nested `pnpm --version` inside the script ok, with no loop), `pnpm add is-number`
over the network ok, the temp-dir copy ok, `pnpx --version` ok. The Node single-executable
app has no trouble being exec'd from an fd.

## 5. Overhead (hyperfine, `-N`, warm cache)

| Command | Mean ± σ |
|---|---|
| `tiny` static binary, plain | 0.39 ms ± 0.05 |
| `tiny` through handler (userns + empty binfmt_misc + exec fd, no bwrap) | 0.93 ms ± 0.10 |
| `tiny` through handler + `sandbox` bash script (bash + git + bwrap) | 9.4 ms ± 0.3 |
| minimal `bwrap --unshare-all … /usr/bin/true` | 4.1 ms ± 0.3 |
| `pnpm --version`, plain | 10.0 ms ± 0.7 |
| `pnpm --version` through handler, no bwrap | 10.6 ms ± 0.7 |
| `pnpm --version` through handler + `sandbox` script | 19.2 ms ± 0.6 |
| `sandbox pnpm --version` (script only, no binfmt) | 18.2 ms ± 0.6 |

- The handler's own cost is about **0.5 ms**.
- The bash script costs about 5 ms more than bwrap alone (bash, `git rev-parse`).
  A Rust handler that builds the bwrap argv itself should give about **10 + 0.5 + ~4 ≈ 15 ms**
  for `pnpm --version`, and less without `--unshare-net`'s new network namespace (we share the
  network anyway).
- Doing the mounts in the handler and skipping bwrap would save roughly another 3–4 ms. That's
  ruled out for now: bwrap is audited and the saving is small.

## 6. Interference with qemu entries and docker buildx

- **qemu entries: none.** Our pattern is exactly pnpm's x86-64 header (e_machine 0x3e). qemu's
  masks match other e_machine values, so no exec can match both. Order doesn't matter.
- **Containers: yes, real interference.** Rootless Docker containers (and BuildKit `RUN`
  steps, Flatpak, other bwrap sandboxes, including the existing `sandbox` script) are child
  user namespaces with no instance of their own, so they **inherit the system entries**. An
  image that ships a byte-identical pnpm (an `archlinux` image doing `pacman -S pnpm`, or a
  bind-mounted host `/usr/bin/pnpm`) matches. Simulated with a bwrap "container" whose root
  doesn't contain the handler:
  - without `F`: `execvp /usr/bin/pnpm: No such file or directory`, a confusing failure that
    would break such a `docker build`
  - with `F` (`TF`): the handler runs inside the container, with AT_EXECFD intact. The handler
    then needs a policy for "not in the initial user namespace" (see the open questions).
- **docker buildx** (`rootless` builder, docker driver, BuildKit through dockerd) uses the
  system's qemu entries for foreign platforms. It's only affected through the container case
  above, and only on an x86-64 image with the same pnpm build. I couldn't test this without a
  system-wide registration.

## 7. Pass-through inside containers (after choosing "containers pass through")

Decision: register with `F`. When the handler finds it is **not in the initial user namespace**
(`stat /proc/self/ns/user` inode ≠ `4026531837`, `PROC_USER_INIT_INO`), it runs the binary
natively instead of sandboxing it. This session's userns inode is 4026531837, and a rootless
Docker container's was 4026533153.

Running natively still needs the loop guard. In a rootless `alpine:3.20` container, using a
static test binary (`spike-src/u.c`):

| Container | `unshare(NEWUSER\|NEWNS)` + mount binfmt_misc |
|---|---|
| default seccomp | **EPERM**: Docker's seccomp profile blocks it |
| `--security-opt seccomp=unconfined` | ok, empty instance mounted |

Fallback without a namespace: exec the binary's own ELF interpreter (PT_INTERP, read from the
fd) as `ld.so --argv0 <argv0> /proc/self/fd/3 args…`. ld.so isn't matched, so there's no loop.
On the host, `ld.so --argv0 pnpm /usr/bin/pnpm run e` (a script that runs `node` and a nested
`pnpm --version`) works, and so does starting from an open fd. Drawback: the process's
`/proc/self/exe` is ld.so, not pnpm. So pass-through tries the userns first and uses ld.so only
on EPERM.

## Bypasses found (all fit the threat model; document in the README)

- `ld.so /usr/bin/pnpm …` isn't caught.
- `unshare --user --map-root-user --mount sh -c 'mount -t binfmt_misc none X; pnpm'` deliberately
  hides the entry. (Without `--map-root-user`, the mount fails.)
- Any other pnpm build or any modified copy (different header).
- Root can remove the entry (`echo -1 > /proc/sys/fs/binfmt_misc/<entry>`), of course.

## Not verified yet (needs root, or a VM)

- System-wide registration in the initial instance. It's the same code path, so the behaviour
  should match.
- `systemd-binfmt` accepting `T`/`F` in `/etc/binfmt.d` (it passes the line through to
  `register`, so it should).
- A real `docker build` on an Arch image with pnpm.
- A pacman upgrade changing the header and the re-register hook.
