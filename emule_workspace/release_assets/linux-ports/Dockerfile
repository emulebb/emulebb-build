# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
FROM docker.io/library/rust:1.98.1-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546
ARG RUST_TARGET
ARG GNU_TRIPLE
ARG DEBIAN_ARCH
RUN set -eu; \
    printf '%s\n' 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261130T000000Z/ trixie main' \
        > /tmp/emulebb-snapshot.list; \
    apt-get -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- update; \
    apt-get -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- \
        install -y --no-install-recommends "gcc-$GNU_TRIPLE" "libc6-dev-$DEBIAN_ARCH-cross" binutils cmake; \
    rm -rf /var/lib/apt/lists/* /tmp/emulebb-snapshot.list
RUN rustup target add --toolchain 1.98.1 "$RUST_TARGET"
