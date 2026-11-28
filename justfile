# muzzle. `just` lists the recipes.

release := "target/x86_64-unknown-linux-gnu/release"

default:
    @just --list

# Build both static binaries (release)
build:
    cargo build --release --locked

# Unit tests
test:
    cargo test --locked

# Namespace tests: unprivileged, in a private user namespace (see tests/ns-test.sh)
ns-test: build
    tests/ns-test.sh test {{ release }}

# pnpm --version, natively and through the handler (hyperfine, in the test namespace)
bench: build
    tests/ns-test.sh bench {{ release }}

# clippy, rustfmt, shellcheck and shfmt
lint:
    cargo clippy --all-targets --locked -- -D warnings
    cargo fmt --check
    shellcheck tests/*.sh dist/deb/build.sh dist/deb/postinst dist/deb/prerm dist/arch/docker-build.sh
    shfmt -d -i 4 tests/*.sh dist/deb/build.sh dist/deb/postinst dist/deb/prerm dist/arch/docker-build.sh

# Build the Arch package (dist/arch/PKGBUILD) without installing it
arch-build:
    cd dist/arch && makepkg -f

# Build the Arch package and install it; pacman asks for sudo
arch:
    cd dist/arch && makepkg -sfi

# Build the Debian/Ubuntu package into target/dist (needs dpkg-deb and jq)
deb: build
    dist/deb/build.sh {{ release }} target/dist

# Build the Arch package into target/dist, in an archlinux container (Docker)
arch-docker:
    dist/arch/docker-build.sh target/dist

# Both packages, as CI builds them for a release
packages: deb arch-docker
