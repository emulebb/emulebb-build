# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
ARG BASE_IMAGE=docker.io/library/rust:1.98.1-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546
FROM ${BASE_IMAGE}
ARG RUST_TARGET
ARG GNU_TRIPLE
ARG DEBIAN_ARCH
ARG DEBIAN_SUITE=trixie
RUN set -eu; \
    set --; \
    if [ "$DEBIAN_ARCH" = i386 ]; then set -- nasm libclang-dev; fi; \
    printf 'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/20261130T000000Z/ %s main\n' "$DEBIAN_SUITE" \
        > /tmp/emulebb-snapshot.list; \
    apt-get -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- update; \
    apt-get -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- \
        install -y --no-install-recommends "gcc-$GNU_TRIPLE" "libc6-dev-$DEBIAN_ARCH-cross" binutils cmake "$@"; \
    rm -rf /var/lib/apt/lists/* /tmp/emulebb-snapshot.list
RUN rustup target add --toolchain 1.98.1 "$RUST_TARGET"
