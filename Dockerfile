# Copyright (C) 2022 Intel Corporation
# SPDX-License-Identifier: MIT

ARG BASEIMAGE=debian:bookworm-slim
ARG BUILD_ID=""
FROM ${BASEIMAGE} AS vmsifter-deps
LABEL build=${BUILD_ID}

ENV DEBIAN_FRONTEND=noninteractive

# update cache and install essential tools
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
  --mount=type=cache,target=/var/cache/apt,sharing=locked <<EOF
set -e
apt-get update
apt-get -y upgrade
apt-get install -y --no-install-recommends \
  git build-essential meson ninja-build \
  python3 python3-dev python3-setuptools \
  iasl uuid-dev libncurses-dev \
  pkg-config libglib2.0-dev libpixman-1-dev \
  libyajl-dev flex bison ninja-build curl cmake libjson-c-dev \
  rsync sudo ccache dmidecode libgcc-11-dev \
  ca-certificates python-dev-is-python3 python3-venv python3-pip
apt-get clean
rm -rf /var/lib/apt/lists/*
EOF

FROM vmsifter-deps AS vmsifter-xtf-builder
LABEL build=${BUILD_ID}

COPY ./xtf/ /code/xtf/
COPY ./patches/ /code/patches/

WORKDIR /code/xtf

ENV DESTDIR="/code/xtf-install"

RUN <<EOF
set -e
patch -p1 < ../patches/0001-xtf-VMSifter-test-execution-VM.patch
make TESTS=tests/vmsifter -e -j "$(nproc)"
make TESTS=tests/vmsifter install
EOF

FROM vmsifter-deps AS vmsifter-xen-builder
LABEL build=${BUILD_ID}
ENV CCACHE_DIR=/root/.ccache
ENV PATH=/usr/lib/ccache:$PATH

COPY ./xen /code/xen/
COPY ./patches/ /code/patches/

ENV DESTDIR="/code/xen-install"

WORKDIR /code/xen

RUN --mount=type=cache,target=/root/.ccache <<EOF
set -e
make distclean
patch -p1 < ../patches/0001-xen-x86-Make-XEN_DOMCTL_get_vcpu_msrs-more-configura.patch
patch -p1 < ../patches/0003-xen-x86-monitor-report-extra-vmexit-information.patch
# QEMU's TCG plugins are unused and don't build under "make -e" (VPATH gets overridden)
./configure --disable-xen --disable-docs  --disable-stubdom --disable-pvshim --enable-githttp \
  --with-extra-qemuu-configure-args="--disable-plugins"
# https://bugzilla.redhat.com/show_bug.cgi?id=2217084
# append "-Wno-declaration-after-statement" flag to python and pygrub Makefile CFLAGS
sed -i '/^PY_CFLAGS\s*=/ s/$/ -Wno-declaration-after-statement/' tools/python/Makefile tools/pygrub/Makefile
make -e -j "$(nproc)" dist-tools
make -e install-tools
EOF

FROM vmsifter-deps AS vmsifter-libvmi-builder
LABEL build=${BUILD_ID}

COPY ./libvmi /code/libvmi
COPY ./patches/ /code/patches/
COPY --from=vmsifter-xen-builder /code/xen-install /code/xen-install

WORKDIR /code/libvmi

RUN <<EOF
set -e
patch -p1 < /code/patches/0001-libvmi-vmexit-instruction-infos.patch
mkdir -p /code/libvmi/build/
rsync -au /code/xen-install/ /
cmake -DCMAKE_INSTALL_PREFIX=/code/libvmi-install \
  -DXenstore_INCLUDE_DIR=/usr/local/include/ \
  -DXen_INCLUDE_DIR=/usr/local/include/ \
  -B /code/libvmi/build/ -S /code/libvmi/
cmake --build /code/libvmi/build --parallel "$(nproc)"
cmake --install /code/libvmi/build
EOF


FROM vmsifter-deps AS vmsifter-injector-builder
LABEL build=${BUILD_ID}

COPY --from=vmsifter-xtf-builder /code/xtf-install/code/xtf/  /code/xtf/
COPY --from=vmsifter-xen-builder /code/xen-install/ /code/xen-install/
COPY --from=vmsifter-libvmi-builder /code/libvmi-install/ /code/libvmi-install/
RUN <<EOF
set -e
rsync -au /code/xen-install/ /
rsync -au /code/libvmi-install/ /usr/local/
EOF

# setup injector
COPY ./injector/ /code/injector/
COPY ./meson.build /code/meson.build
WORKDIR /code
RUN <<EOF
meson setup build
ninja -C build install
EOF

FROM rust:1-bookworm AS vmsifter-builder
LABEL build=${BUILD_ID}

# keystone, the assembler of the Drizzler fuzzer, is built from source
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
  --mount=type=cache,target=/var/cache/apt,sharing=locked <<EOF
set -e
apt-get update
apt-get install -y --no-install-recommends cmake g++ python3 python3-dev
EOF

WORKDIR /code
COPY ./Cargo.toml ./Cargo.lock ./
COPY ./src ./src
# the target directory is a cache mount: the binaries have to leave it in the same step
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
  --mount=type=cache,target=/code/target,sharing=locked <<EOF
set -e
cargo build --release --locked --bin vmsifter --bin csvdiff
cp target/release/vmsifter target/release/csvdiff /usr/local/bin/
EOF

FROM ${BASEIMAGE} AS vmsifter
LABEL build=${BUILD_ID}

COPY --from=vmsifter-xtf-builder /code/xtf-install/code/xtf/  /code/xtf/
COPY --from=vmsifter-injector-builder /usr/local/bin/injector /usr/local/bin/injector
COPY --from=vmsifter-builder /usr/local/bin/vmsifter /usr/local/bin/csvdiff /usr/local/bin/

RUN --mount=type=bind,from=vmsifter-xen-builder,source=/code/xen-install,target=/code/xen-install \
  --mount=type=bind,from=vmsifter-libvmi-builder,source=/code/libvmi-install,target=/code/libvmi-install <<EOF
set -e
apt-get update && apt-get install --no-install-recommends -y \
  rsync sudo dmidecode libyajl-dev \
  libjson-c-dev libglib2.0-dev libpixman-1-dev
rsync -au /code/xen-install/ /
rsync -au /code/libvmi-install/ /usr/local/
# cleanup
apt-get upgrade -y
apt-get clean
rm -rf /var/lib/apt/lists/*
EOF

# ensure xl is setuid
RUN chmod u+s /usr/local/sbin/xl
# ensure injector is setuid to access xc interface
RUN chmod u+s /usr/local/bin/injector

RUN <<EOF
set -e
echo "%sudo	ALL=(ALL:ALL) NOPASSWD:ALL" > /etc/sudoers.d/sudogrp
# create group for developers
groupadd dev
# create first 50 users (avoid "I have no name" and "sudo: you do not exist in the passwd database")
for i in $(seq 50); do
    useradd --create-home "runner${i}" --groups dev
    # create "$HOME/.sudo_as_admin_successful" to prevent annoying message from Ubuntu /etc/bash.bashrc
    # https://askubuntu.com/questions/813942/is-it-possible-to-stop-sudo-as-admin-successful-being-created
    touch "/home/runner${i}/.sudo_as_admin_successful"
done
EOF

RUN mkdir /workdir && chmod o+w /workdir
VOLUME ["/workdir"]

WORKDIR /code/
# xtf has been copied in /code
ENV VMSIFTER_INJECTOR__XENVM__XTF_PATH=/code/xtf
ENV VMSIFTER_WORKDIR=/workdir
RUN ldconfig && mkdir -p /var/run/xen

ENTRYPOINT ["vmsifter"]
