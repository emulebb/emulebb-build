# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
ARG BASE_IMAGE=docker.io/library/rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
ARG RUST_IMAGE=${BASE_IMAGE}
ARG TOOLCHAIN_STAGE=base

FROM ${RUST_IMAGE} AS pinned-rust
FROM ${BASE_IMAGE} AS base
FROM base AS with-pinned-rust
COPY --from=pinned-rust /usr/local/rustup /usr/local/rustup
COPY --from=pinned-rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH

FROM ${TOOLCHAIN_STAGE}
ARG RUST_TARGET
ARG GNU_TRIPLE
ARG DEBIAN_ARCH
ARG DEBIAN_SUITE=trixie
RUN set -eu; \
    set --; \
    if [ "$DEBIAN_ARCH" = i386 ]; then set -- nasm libclang-dev; fi; \
    if [ "$DEBIAN_SUITE" = forky ]; then set -- make g++; fi; \
    printf 'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/20261130T000000Z/ %s main\n' "$DEBIAN_SUITE" \
        > /tmp/emulebb-snapshot.list; \
    apt-get -o APT::Update::Error-Mode=any \
        -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- update; \
    apt-get -o Dir::Etc::sourcelist=/tmp/emulebb-snapshot.list -o Dir::Etc::sourceparts=- \
        install -y --no-install-recommends "gcc-$GNU_TRIPLE" "libc6-dev-$DEBIAN_ARCH-cross" binutils cmake "$@"; \
    rm -rf /var/lib/apt/lists/* /tmp/emulebb-snapshot.list
ENV RUSTUP_TOOLCHAIN=1.101.0
RUN rustup toolchain install 1.101.0 --profile minimal --no-self-update --target "$RUST_TARGET"
