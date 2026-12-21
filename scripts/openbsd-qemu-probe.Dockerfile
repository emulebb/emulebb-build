FROM ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS build
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::Retries=4 update && apt-get -o Acquire::Retries=4 install -y --no-install-recommends build-essential python3 python3-venv python3-setuptools python3-pip-whl python3-packaging pkg-config ninja-build libglib2.0-dev libpixman-1-dev libfdt-dev zlib1g-dev libzstd-dev libbz2-dev liblzma-dev xz-utils ca-certificates file
RUN apt-get -o Acquire::Retries=4 install -y --no-install-recommends python3-wheel python3-yaml
RUN mkdir /bench /result && chown 1000:1000 /bench /result
USER 1000:1000
WORKDIR /bench
COPY --chown=1000:1000 qemu-11.1.4.tar.xz .
RUN --network=none echo '2ec793f6eb71425797906837e05f7539df2ba580810d5bcfcbb06f2dc9b07458  qemu-11.1.4.tar.xz' | sha256sum -c - && tar -xf qemu-11.1.4.tar.xz && mkdir build
WORKDIR /bench/build
RUN --network=none nice -n 15 ../qemu-11.1.4/configure --prefix=/opt/emulebb-qemu-11.1.4 --target-list=aarch64-softmmu --disable-user --disable-docs --disable-download --disable-guest-agent --disable-plugins --disable-kvm --disable-werror
RUN --network=none nice -n 15 ninja -j3 qemu-system-aarch64 qemu-img && mkdir -p /result/bin && install -s -m755 qemu-system-aarch64 qemu-img /result/bin/ && cp meson-logs/meson-log.txt /result/ && dpkg-query -W > /result/packages.txt && cd /result && (bin/qemu-system-aarch64 --version && bin/qemu-img --version && ldd bin/qemu-system-aarch64 && ldd bin/qemu-img) > versions.txt && sha256sum bin/* > SHA256SUMS
FROM scratch
COPY --from=build /result/ /
