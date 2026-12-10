#!/bin/bash
# Namespace tests for muzzle, unprivileged (the method from notes/spikes.md).
#
#   tests/ns-test.sh [test|bench] TARGET_DIR
#
# Re-runs itself in `unshare --user --map-root-user --mount` (called U1 here). In U1 it
# overlays /etc and /var/lib so muzzle's real paths (/etc/muzzle, /etc/binfmt.d,
# /var/lib/muzzle, and a fake /etc/passwd whose uid 0 home is a scratch home) can be
# written, mounts a private binfmt_misc on /proc/sys/fs/binfmt_misc, registers pnpm with
# `muzzle apply`, and runs the matrix. Nothing outside U1 is touched apart from the scratch
# directory under target/.
#
# U1 stands in for the host: muzzle records U1's user namespace as host_userns, so the
# handler sandboxes there and passes through in child namespaces (nested bwrap stands in
# for a container).
set -uo pipefail

mode=${1:-test}
target=${2:-target/x86_64-unknown-linux-gnu/release}

if [ "${MUZZLE_NS_INNER:-}" != 1 ]; then
    if [ ! -x "$target/muzzle" ] || [ ! -x "$target/muzzle-handler" ]; then
        echo "build first: cargo build --release" >&2
        exit 2
    fi
    S=$(realpath -m target/ns-test)
    if [ -d "$S" ]; then
        chmod -R u+rwx "$S" 2>/dev/null
        rm -rf "$S"
    fi
    mkdir -p "$S"
    export MUZZLE_NS_INNER=1 S
    exec unshare --user --map-root-user --mount -- "$0" "$mode" "$(realpath "$target")"
fi

repo=$(realpath "$(dirname "$0")/..")
M="$target/muzzle"
H="$S/muzzle-handler"
cp "$target/muzzle-handler" "$H"

# ---- setup in U1 -------------------------------------------------------------------------

mkdir -p "$S"/{etc-up,etc-work,var-up,var-work}
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$S/etc-up,workdir=$S/etc-work" /etc
mount -t overlay overlay -o "lowerdir=/var/lib,upperdir=$S/var-up,workdir=$S/var-work" /var/lib
mount -t binfmt_misc none /proc/sys/fs/binfmt_misc

# uid 0 in U1 gets a scratch home. The environment's HOME stays the real one, which also
# shows the handler doesn't trust it.
HOMEDIR="$S/home"
mkdir -p "$HOMEDIR"
awk -F: -v OFS=: -v h="$HOMEDIR" '$3 == 0 { $6 = h } { print }' /etc/passwd >"$S/passwd"
# New directories at the top of an overlay belong to U1's root, but existing files and
# subdirectories keep the real root's (unmapped) ownership, so bind scratch copies over them.
mount --bind "$S/passwd" /etc/passwd
mkdir -p "$S/binfmt.d"
mount --bind "$S/binfmt.d" /etc/binfmt.d
# On a host where muzzle is installed, its directories exist too: hide them behind empty
# scratch ones, so the test neither trips over their ownership nor sees the host's state.
for d in /etc/muzzle /var/lib/muzzle; do
    if [ -d "$d" ]; then
        mkdir -p "$S/hide$d"
        mount --bind "$S/hide$d" "$d"
    fi
done
# The audit log goes to a listener on a scratch journal socket, not the host's journald.
mkdir -p "$S/journal"
mount --bind "$S/journal" /run/systemd/journal
JLOG="$S/journal.log"
: >"$JLOG"
socat -u UNIX-RECV:/run/systemd/journal/socket,unlink-early "OPEN:$JLOG,creat,append" 2>/dev/null &
socat_pid=$!
trap 'kill "$socat_pid" 2>/dev/null' EXIT
for _ in $(seq 50); do
    [ -S /run/systemd/journal/socket ] && break
    sleep 0.02
done
unset XDG_DATA_HOME XDG_CACHE_HOME XDG_CONFIG_HOME
echo marker >"$HOMEDIR/outside-marker"

P="$HOMEDIR/proj"
mkdir -p "$P"
git -C "$P" init -q
cat >"$P/package.json" <<'EOF'
{
  "name": "proj",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "probe": "sh ./probe.sh"
  }
}
EOF
escape_tmp=/tmp/muzzle-ns-test-escape-$$
printf "marker=%s\nescape_tmp=%s\n" "$HOMEDIR/outside-marker" "$escape_tmp" >"$P/probe.sh"
cat >>"$P/probe.sh" <<'EOF'
echo "home=$HOME"
if [ -e "$marker" ]; then echo home-visible; else echo home-hidden; fi
if touch /usr/muzzle-escape 2>/dev/null; then echo usr-writable; else echo usr-ro; fi
if touch .git/hooks/evil 2>/dev/null; then echo git-writable; else echo git-ro; fi
touch "$HOME/../escape" "$escape_tmp" 2>/dev/null
touch written-by-script && echo project-rw
echo "nested=$(pnpm --version)"
EOF

cat >"$P/argv0.sh" <<'EOF'
tr '\0' ' ' </proc/$PPID/cmdline
EOF

cat >"$P/exe.sh" <<'EOF'
readlink /proc/$PPID/exe
EOF

cat >"$P/env.sh" <<'EOF'
echo "CC_aarch64=${CC_aarch64-unset} CC=${CC-unset} XCC_x=${XCC_x-unset}"
EOF

mkdir -p /etc/muzzle/profiles
cp "$repo/templates/pnpm.toml" /etc/muzzle/profiles/pnpm.toml

ver=$(/usr/lib/ld-linux-x86-64.so.2 /usr/bin/pnpm --version)

pass=0
fail=0
ok() {
    pass=$((pass + 1))
    printf '  ok    %s\n' "$1"
}
bad() {
    fail=$((fail + 1))
    printf '  FAIL  %s\n' "$1"
    shift
    printf '        %s\n' "$@"
}
# t NAME RC PATTERN CMD...: CMD must exit RC and its output (stdout+stderr) match PATTERN.
t() {
    local name=$1 rc=$2 pat=$3 out got
    shift 3
    out=$("$@" 2>&1)
    got=$?
    if [ "$got" = "$rc" ] && grep -Eq -- "$pat" <<<"$out"; then
        ok "$name"
    else
        bad "$name" "want rc=$rc /$pat/, got rc=$got:" "$(head -c 600 <<<"$out")"
    fi
}

# logged NAME PATTERN...: every PATTERN (grep -E) appears in what was logged since the last
# `: >"$JLOG"`. Waits up to a second for socat to write it.
logged() {
    local name=$1 p miss
    shift
    for _ in $(seq 50); do
        miss=
        for p in "$@"; do
            grep -aEq -- "$p" "$JLOG" || miss=$p
        done
        [ -z "$miss" ] && break
        sleep 0.02
    done
    if [ -z "$miss" ]; then
        ok "$name"
    else
        bad "$name" "no /$miss/ in the log:" "$(head -c 600 "$JLOG" | tr '\0' ' ')"
    fi
}

t "apply registers pnpm" 0 "register muzzle-pnpm" "$M" --handler "$H" apply
if ! grep -q 'flags: .*T' /proc/sys/fs/binfmt_misc/muzzle-pnpm 2>/dev/null; then
    echo "registration failed; stopping" >&2
    exit 1
fi

if [ "$mode" = bench ]; then
    cd "$P" || exit 2
    hyperfine -N --warmup 5 \
        -n plain "/usr/lib/ld-linux-x86-64.so.2 /usr/bin/pnpm --version" \
        -n muzzle "/usr/bin/pnpm --version"
    exit 0
fi

echo "state commands"
t "check: in sync after apply" 0 "in sync" "$M" --handler "$H" check
t "apply again: nothing to do" 0 "nothing to do" "$M" --handler "$H" apply
t "list shows live" 0 "pnpm .*live" "$M" --handler "$H" list
t "doctor: no failures" 0 "ok +profile pnpm" "$M" --handler "$H" doctor
t "binfmt.d file written" 0 ":muzzle-pnpm:M:0:.*:TF" cat /etc/binfmt.d/muzzle-pnpm.conf
t "compiled.json records U1" 0 "\"host_userns\": $(stat -Lc %i /proc/self/ns/user)" cat /var/lib/muzzle/compiled.json
t "check --json" 0 '"in_sync":true' "$M" --handler "$H" --json check

echo "every way of starting pnpm is sandboxed (spike 2)"
cd "$P" || exit 2
t "pnpm run probe: HOME hidden" 0 "home-hidden" pnpm run probe
t "pnpm run probe: /usr read-only" 0 "usr-ro" pnpm run probe
t "pnpm run probe: .git read-only" 0 "git-ro" pnpm run probe
t "pnpm run probe: project writable" 0 "project-rw" pnpm run probe
t "pnpm run probe: HOME from passwd" 0 "home=$HOMEDIR" pnpm run probe
t "nested pnpm inside the sandbox (no loop)" 0 "nested=$ver" pnpm run probe
if [ -e "$S/escape" ] || [ -e "$escape_tmp" ]; then
    bad "writes outside the project stay in the sandbox" "$S/escape or $escape_tmp exists"
else
    ok "writes outside the project stay in the sandbox"
fi
if [ -e "$P/written-by-script" ]; then ok "project write landed"; else bad "project write landed" "missing"; fi
t "pnpm --version" 0 "^$ver$" pnpm --version
t "/usr/bin/pnpm --version" 0 "^$ver$" /usr/bin/pnpm --version
if [ -e /usr/bin/pn ]; then t "pn (symlink)" 0 "^$ver$" pn --version; fi
if [ -e /usr/bin/pnpx ]; then t "pnpx (sh script)" 0 "^$ver$" pnpx --version; fi
cp /usr/bin/pnpm "$S/pnpm-copy"
ln -s /usr/bin/pnpm "$S/othername"
t "full copy elsewhere, probe" 0 "home-hidden" "$S/pnpm-copy" run probe
t "symlink with another name, probe" 0 "home-hidden" "$S/othername" run probe
t "exec -a weird, probe" 0 "home-hidden" bash -c 'exec -a weird /usr/bin/pnpm run probe'
t "relative path ../../pnpm-copy" 0 "^$ver$" ../../pnpm-copy --version
t "argv[0] is restored inside the sandbox" 0 "^weird exec" bash -c 'exec -a weird /usr/bin/pnpm exec sh ./argv0.sh'
t "control: /usr/bin/true unaffected" 0 "" /usr/bin/true

echo "audit log"
: >"$JLOG"
pnpm run probe >/dev/null 2>&1
logged "sandboxed run logged" "^SYSLOG_IDENTIFIER=muzzle$" "^MUZZLE_DECISION=sandboxed$" \
    "^MUZZLE_PROFILE=pnpm$" "^MUZZLE_SOURCE=handler$" "^MUZZLE_HOST=1$" \
    "^MUZZLE_BINARY=/usr/bin/pnpm$" "^MUZZLE_PROJECT=$P$" "^MUZZLE_ARGV=pnpm run probe$" \
    "^PRIORITY=6$"
if [ "$(grep -ac '^MUZZLE_DECISION=' "$JLOG")" = 1 ]; then
    ok "one entry for one run (the nested pnpm isn't logged)"
else
    bad "one entry for one run" "$(grep -a '^MUZZLE_' "$JLOG")"
fi
: >"$JLOG"
"$S/pnpm-copy" --version >/dev/null
logged "a copy is logged under its own path" "^MUZZLE_BINARY=$S/pnpm-copy$"
: >"$JLOG"
secret=hunter2-$$-secret
pnpm --version --password="$secret" --otp "$secret" "https://u:$secret@example.com/x" >/dev/null 2>&1
logged "secrets redacted" "^MUZZLE_ARGV=pnpm --version '--password=<redacted>' --otp '<redacted>' 'https://<redacted>@example.com/x'$"
if grep -aq -- "$secret" "$JLOG"; then
    bad "no secret in the entry" "$(grep -a -- "$secret" "$JLOG")"
else
    ok "no secret in the entry"
fi
: >"$JLOG"
"$M" run pnpm -- true
logged "muzzle run logged" "^MUZZLE_SOURCE=run$" "^MUZZLE_DECISION=sandboxed$" "^MUZZLE_ARGV=true$"
# muzzle log execs journalctl; a fake one prints the arguments it got.
mkdir -p "$S/fakebin"
printf '#!/bin/sh\necho "journalctl $*"\n' >"$S/fakebin/journalctl"
chmod +x "$S/fakebin/journalctl"
jl() { PATH="$S/fakebin:$PATH" "$M" log "$@"; }
t "log: plain journalctl args" 0 "^journalctl SYSLOG_IDENTIFIER=muzzle -f --since today$" jl -f --since today
t "log PROFILE" 0 "^journalctl SYSLOG_IDENTIFIER=muzzle MUZZLE_PROFILE=pnpm -f$" jl pnpm -f
t "log BINARY maps to its profile" 0 "^journalctl SYSLOG_IDENTIFIER=muzzle MUZZLE_PROFILE=pnpm$" jl /usr/bin/pnpm
t "log on an unprotected file matches that file" 0 "^journalctl SYSLOG_IDENTIFIER=muzzle MUZZLE_BINARY=$S/pnpm-copy$" jl "$S/pnpm-copy"
t "log on a missing profile notes it" 0 "note: no profile gone" jl gone
t "log rejects a bad profile name" 2 "invalid profile name" jl Bad
t "doctor: audit log ok" 0 "ok +audit log" "$M" --handler "$H" doctor
kill "$socat_pid"
wait "$socat_pid" 2>/dev/null
t "no listener on the socket: still runs" 0 "^$ver$" pnpm --version
rm -f /run/systemd/journal/socket
t "no journal socket: still runs" 0 "^$ver$" pnpm --version
t "doctor: no journal socket is a warning" 0 "warn +audit log" "$M" --handler "$H" doctor
socat -u UNIX-RECV:/run/systemd/journal/socket,unlink-early "OPEN:$JLOG,creat,append" 2>/dev/null &
socat_pid=$!
for _ in $(seq 50); do
    [ -S /run/systemd/journal/socket ] && break
    sleep 0.02
done
t "pnpm add over the network" 0 "is-number" pnpm add is-number
t "the store is in the scratch home" 0 "" test -d "$HOMEDIR/.local/share/pnpm/store"

echo "fail closed"
: >"$JLOG"
t "cwd = HOME is refused" 126 "contains your home folder" bash -c "cd '$HOMEDIR' && pnpm --version"
logged "refusal logged with its reason" "^MUZZLE_DECISION=refused$" "^PRIORITY=4$" \
    "^MUZZLE_CWD=$HOMEDIR$" "^MUZZLE_REASON=refusing to use .* as the project"
: >"$JLOG"
t "handler run directly" 126 "started by the kernel" "$H"
logged "direct handler run logged" "^MUZZLE_REASON=muzzle-handler is started by the kernel"
t "XDG_CACHE_HOME outside HOME is refused" 126 "not inside your home folder" env XDG_CACHE_HOME=/var/tmp pnpm --version
chmod g+w /var/lib/muzzle/compiled.json
t "group-writable compiled.json" 126 "must be owned by root" pnpm --version
chmod g-w /var/lib/muzzle/compiled.json
cp /var/lib/muzzle/compiled.json "$S/compiled.bak"
echo '{' >/var/lib/muzzle/compiled.json
t "corrupt compiled.json" 126 "muzzle: /var/lib/muzzle/compiled.json" pnpm --version
cat "$S/compiled.bak" >/var/lib/muzzle/compiled.json
t "restored" 0 "^$ver$" pnpm --version

echo "containers and other sandboxes pass through (spike 7)"
nest() { bwrap --unshare-user --dev-bind / / "$@"; }
t "nested userns: passthrough, runs natively" 0 "home-visible" nest pnpm run probe
: >"$JLOG"
nest pnpm --version >/dev/null
logged "passthrough logged" "^MUZZLE_DECISION=passthrough$" "^MUZZLE_HOST=0$" "^PRIORITY=5$" \
    "^MUZZLE_REASON=outside the host's user namespace \(in_container = passthrough\)$"
t "nested userns + no compiled.json: passthrough" 0 "home-visible" \
    nest --tmpfs /var/lib/muzzle pnpm run probe
t "nested userns: the binary itself runs" 0 "^/usr/bin/pnpm$" nest pnpm exec sh ./exe.sh
t "nested userns, userns creation blocked: runs" 0 "^$ver$" \
    nest --disable-userns pnpm --version
t "nested userns, userns creation blocked: through ld.so" 0 "ld-linux" \
    nest --disable-userns pnpm exec sh ./exe.sh
sed -i 's/^in_container = .*/in_container = "deny"/' /etc/muzzle/profiles/pnpm.toml
t "check: apply needed after a profile edit" 1 "write /var/lib/muzzle/compiled.json" "$M" --handler "$H" check
t "apply the deny profile" 0 "write /var/lib/muzzle/compiled.json" "$M" --handler "$H" apply
t "in_container = deny" 126 "not allowed to run inside a container" nest pnpm --version
sed -i 's/^in_container = .*/in_container = "sandbox"/' /etc/muzzle/profiles/pnpm.toml
"$M" --handler "$H" -q apply
t "in_container = sandbox" 0 "home-hidden" nest pnpm run probe
sed -i 's/^in_container = .*/in_container = "passthrough"/' /etc/muzzle/profiles/pnpm.toml
"$M" --handler "$H" -q apply

echo "env.pass prefixes"
envrun() { env CC_aarch64=gcc-a CC=cc XCC_x=x pnpm exec sh ./env.sh; }
t "without a prefix entry: nothing passed" 0 "^CC_aarch64=unset CC=unset XCC_x=unset$" envrun
cp /etc/muzzle/profiles/pnpm.toml "$S/pnpm.toml.bak"
sed -i 's/^pass = \[/pass = ["CC_*", /' /etc/muzzle/profiles/pnpm.toml
"$M" --handler "$H" -q apply
t "CC_* passes CC_aarch64 only" 0 "^CC_aarch64=gcc-a CC=unset XCC_x=unset$" envrun
sed -i 's/^pass = \[/pass = ["*", /' /etc/muzzle/profiles/pnpm.toml
t "a bare * is refused" 1 "warning: skipping profile pnpm: .*env.pass: a bare" "$M" --handler "$H" check
cat "$S/pnpm.toml.bak" >/etc/muzzle/profiles/pnpm.toml
"$M" --handler "$H" -q apply
t "restored: nothing passed" 0 "^CC_aarch64=unset CC=unset XCC_x=unset$" envrun

echo "upgrades and removal"
touch "$H"
t "check: handler file changed" 1 "handler file changed" "$M" --handler "$H" check
t "apply re-pins the handler" 0 "register muzzle-pnpm" "$M" --handler "$H" apply
t "in sync again" 0 "in sync" "$M" --handler "$H" check
cat >/etc/muzzle/profiles/true.toml <<'EOF'
binary = "/usr/bin/true"
EOF
t "critical package skipped" 0 "warning: skipping profile true: .*looks critical" "$M" --handler "$H" apply
t "critical package not registered" 1 "" test -e /proc/sys/fs/binfmt_misc/muzzle-true
t "doctor fails on the skipped profile" 1 "fail +profile true" "$M" --handler "$H" doctor
rm /etc/muzzle/profiles/true.toml
cp /etc/muzzle/profiles/pnpm.toml "$S/pnpm.toml"
sed -i "s|^binary = .*|binary = \"$S/gone\"|" /etc/muzzle/profiles/pnpm.toml
t "binary gone: apply skips and unregisters" 0 "unregister muzzle-pnpm \(invalid profile\)" "$M" --handler "$H" apply
t "binary gone: warning shown with -q" 0 "warning: skipping profile pnpm" "$M" --handler "$H" -q apply
t "binary gone: check in sync" 0 "^in sync" "$M" --handler "$H" check
t "binary gone: check still warns" 0 "warning: skipping profile pnpm" "$M" --handler "$H" check
t "binary gone: --json lists it" 0 '"skipped":\[\{"error":.*"profile":"pnpm"' "$M" --handler "$H" --json check
t "binary gone: binfmt.d file removed" 1 "" test -e /etc/binfmt.d/muzzle-pnpm.conf
cp "$S/pnpm.toml" /etc/muzzle/profiles/pnpm.toml
t "binary back: apply registers again" 0 "register muzzle-pnpm" "$M" --handler "$H" apply
t "denylisted binary refused" 2 "denylist" "$M" --root "$S/r" add sh --binary /usr/bin/sh
mkdir -p "$S/r/usr/share/muzzle/templates"
cp "$repo/templates/pnpm.toml" "$S/r/usr/share/muzzle/templates/"
t "add from a template (--root)" 0 "wrote" "$M" --root "$S/r" add pnpm2 --binary "$S/pnpm-copy" --template pnpm
t "added profile names the binary" 0 "^binary = \"$S/pnpm-copy\"" cat "$S/r/etc/muzzle/profiles/pnpm2.toml"
t "add refuses to overwrite" 2 "already exists" "$M" --root "$S/r" add pnpm2 --binary "$S/pnpm-copy"
mv /etc/muzzle/profiles/pnpm.toml "$S/pnpm.toml"
t "apply after removing the profile" 0 "unregister muzzle-pnpm \(no profile\)" "$M" --handler "$H" apply
t "entry gone" 1 "" test -e /proc/sys/fs/binfmt_misc/muzzle-pnpm
t "binfmt.d file gone" 1 "" test -e /etc/binfmt.d/muzzle-pnpm.conf
t "pnpm runs natively again" 0 "home-visible" pnpm run probe
mv "$S/pnpm.toml" /etc/muzzle/profiles/pnpm.toml
"$M" --handler "$H" -q apply
t "uninstall" 0 "unregister muzzle-pnpm" "$M" --handler "$H" uninstall
t "uninstall keeps profiles" 0 "" test -e /etc/muzzle/profiles/pnpm.toml
t "apply --if-configured with only a profile still applies" 0 "register" "$M" --handler "$H" apply --if-configured

echo
rm -f "$escape_tmp"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
