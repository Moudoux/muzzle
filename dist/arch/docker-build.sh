#!/bin/bash
# Builds the Arch package in an archlinux:base-devel container (for CI, or a machine
# without makepkg). Works with rootless and rootful Docker.
#
#   dist/arch/docker-build.sh OUT_DIR
#
# The repository is mounted read-only and copied (without target/ and makepkg's own output)
# to a build user's home, since makepkg refuses to run as root. The package lands in OUT_DIR.
set -euo pipefail

# Pinned for reproducible CI; `pacman -Syu` brings it up to date anyway.
image=archlinux:base-devel@sha256:a1d4b509c51fc68dcc7ee1f88342fe26b1f65e6775c3aff26f196141e6c76a6f

if [ "${1:-}" = --inside ]; then
    pacman -Syu --noconfirm --needed rust bubblewrap >/dev/null
    useradd -m builder
    tar -C /src --exclude=./target --exclude=./.git --exclude=./dist/arch/src \
        --exclude=./dist/arch/pkg --exclude='./dist/arch/*.pkg.tar.*' -cf - . |
        tar -C /home/builder --one-top-level=muzzle -xf -
    chown -R builder: /home/builder/muzzle
    su builder -c 'cd ~/muzzle/dist/arch && makepkg -f --noconfirm'
    cp /home/builder/muzzle/dist/arch/*.pkg.tar.zst /out/
    exit 0
fi

if [ $# -ne 1 ]; then
    echo "usage: $0 OUT_DIR" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
docker run --rm -v "$root:/src:ro" -v "$out:/out" "$image" /src/dist/arch/docker-build.sh --inside
ls "$out"/*.pkg.tar.zst
