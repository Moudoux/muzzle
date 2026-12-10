#!/bin/bash
# Builds the Debian/Ubuntu package from already-built static binaries.
#
#   dist/deb/build.sh RELEASE_DIR OUT_DIR
#
# Needs dpkg-deb and jq. The version comes from Cargo.toml, with Debian revision 1.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 RELEASE_DIR OUT_DIR" >&2
    exit 2
fi
rel=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

for b in muzzle muzzle-handler; do
    if [ ! -x "$rel/$b" ]; then
        echo "$rel/$b is missing; run \`just build\` first" >&2
        exit 2
    fi
    if grep -q INTERP < <(readelf -lW "$rel/$b"); then
        echo "$rel/$b is dynamically linked; the handler must be static" >&2
        exit 1
    fi
done

version=$(cargo metadata --manifest-path "$root/Cargo.toml" --no-deps --format-version 1 |
    jq -r '.packages[] | select(.name == "muzzle") | .version')
pkg="muzzle_${version}-1_amd64"
# Timestamps from the last commit, so the package is reproducible (dpkg-deb clamps mtimes to
# SOURCE_DATE_EPOCH).
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)
fi
export SOURCE_DATE_EPOCH
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
d="$stage/$pkg"

install -Dm755 "$rel/muzzle" "$d/usr/bin/muzzle"
install -Dm755 "$rel/muzzle-handler" "$d/usr/lib/muzzle/muzzle-handler"
install -Dm644 -t "$d/usr/share/muzzle/templates/" "$root"/templates/*.toml
install -Dm644 "$root/README.md" "$d/usr/share/doc/muzzle/README.md"
install -Dm644 "$here/apparmor-muzzle" "$d/etc/apparmor.d/muzzle"

# Machine-readable copyright file, with the license text indented and blank lines as " .".
{
    printf 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n'
    printf 'Upstream-Name: muzzle\nSource: https://github.com/Moudoux/muzzle\n\n'
    printf 'Files: *\nCopyright: %s\nLicense: MIT\n' \
        "$(sed -n 's/^Copyright (c) //p' "$root/LICENSE")"
    sed -n '/^Permission is hereby granted/,$p' "$root/LICENSE" | sed 's/^$/./; s/^/ /'
} >"$d/usr/share/doc/muzzle/copyright"
chmod 644 "$d/usr/share/doc/muzzle/copyright"
cat <<CHANGELOG | gzip -9n >"$d/usr/share/doc/muzzle/changelog.Debian.gz"
muzzle (${version}-1) unstable; urgency=medium

  * Upstream release ${version}; see https://github.com/Moudoux/muzzle/releases.

 -- Moudoux <14980525+Moudoux@users.noreply.github.com>  $(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")
CHANGELOG
chmod 644 "$d/usr/share/doc/muzzle/changelog.Debian.gz"
# Static-pie binaries look like shared libraries to lintian.
install -Dm644 /dev/stdin "$d/usr/share/lintian/overrides/muzzle" <<'OVERRIDES'
muzzle: shared-library-lacks-prerequisites [usr/bin/muzzle]
muzzle: shared-library-lacks-prerequisites [usr/lib/muzzle/muzzle-handler]
muzzle: no-manual-page [usr/bin/muzzle]
OVERRIDES

mkdir -p "$d/DEBIAN"
install -m755 "$here/postinst" "$here/prerm" "$d/DEBIAN/"
install -m644 "$here/triggers" "$d/DEBIAN/triggers"
echo /etc/apparmor.d/muzzle >"$d/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$d" | cut -f1)
cat >"$d/DEBIAN/control" <<CONTROL
Package: muzzle
Version: ${version}-1
Architecture: amd64
Maintainer: Moudoux <14980525+Moudoux@users.noreply.github.com>
Installed-Size: $size
Depends: bubblewrap
Section: admin
Priority: optional
Homepage: https://github.com/Moudoux/muzzle
Description: force chosen binaries to always run inside a bubblewrap sandbox
 muzzle uses binfmt_misc to catch every exec of a protected binary (pnpm, for
 example) and runs it in a bubblewrap sandbox that can only write the current
 project. It prevents accidental unsandboxed runs; it is not a security
 boundary against code already running as the user.
 .
 Experimental on Debian and Ubuntu: needs a kernel with binfmt_misc's T flag.
 Run "muzzle doctor" after installing.
CONTROL

mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz --build "$d" "$out/$pkg.deb" >/dev/null
echo "$out/$pkg.deb"
