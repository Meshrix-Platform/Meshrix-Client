ARG MANYLINUX_IMAGE=
# The aarch64 default keeps a bare `docker build` pinned; the build script
# always passes the digest for the detected daemon architecture.
FROM ${MANYLINUX_IMAGE:-quay.io/pypa/manylinux_2_28_aarch64@sha256:abd1230aa9e4058a74b89d27cd14ba18c0db036d7bfe6e6f219a29ea63c24eb6}

ARG RUST_TOOLCHAIN=1.95.0
ARG CROSS_ARCH=x86_64

ENV CARGO_HOME=/opt/cargo \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:/opt/python/cp313-cp313/bin:${PATH}

# The host dnf.conf ships tsflags=nodocs and --setopt=tsflags=... appends
# rather than replaces, so nodocs must be removed before any package or sysroot
# transaction or every %doc/%license file (including the license texts
# packaging collects) is stripped.
RUN sed -i '/^tsflags=nodocs$/d' /etc/dnf/dnf.conf

RUN dnf -y --setopt=install_weak_deps=False install \
      cmake \
      git \
      binutils \
      protobuf-compiler \
      pkgconf-pkg-config \
      fontconfig-devel \
      freetype-devel \
      wayland-devel \
      libxkbcommon-devel \
      libX11-devel \
      libXcursor-devel \
      libXi-devel \
      libXrandr-devel \
      libXinerama-devel \
      libXxf86vm-devel \
      mesa-libGL-devel \
      mesa-libEGL-devel \
    && dnf clean all

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}"

RUN rustup target add \
      aarch64-unknown-linux-gnu \
      aarch64-unknown-linux-musl \
      x86_64-unknown-linux-gnu \
      x86_64-unknown-linux-musl \
    && cargo install --locked --jobs 2 --root /opt/cargo --version 0.23.3 cargo-zigbuild \
    && python3.13 -m pip install --no-cache-dir ziglang==0.15.2 \
    && chmod -R a+rX /opt/cargo /opt/rustup

# `filesystem` must land first: its /lib64 entry is a symlink and rpm cannot
# replace a real directory created by an earlier package in one transaction.
RUN dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      install filesystem \
    && dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      install \
        glibc-devel \
        libstdc++-devel \
        fontconfig-devel \
        freetype-devel \
        wayland-devel \
        libxkbcommon-devel \
        libX11-devel \
        libXcursor-devel \
        libXi-devel \
        libXrandr-devel \
        libXinerama-devel \
        libXxf86vm-devel \
        mesa-libGL-devel \
        mesa-libEGL-devel \
        pkgconf-pkg-config \
    && dnf clean all

RUN ln -s /opt/python/cp313-cp313/lib/python3.13/site-packages/ziglang/zig /usr/local/bin/zig

# The manylinux base excludes documentation by default. Restore only the
# installed GUI runtime packages so packaging can select their license texts.
RUN dnf -y --setopt=tsflags= reinstall \
      fontconfig \
      freetype \
      expat \
      libuuid \
      libpng \
      zlib \
      bzip2-libs \
      libX11 \
      libX11-xcb \
      libXrender \
      libXcursor \
      libXi \
      libxcb \
      libXau \
      libXext \
      libXfixes \
      libXrandr \
      libXinerama \
      libXxf86vm \
      libwayland-client \
      libwayland-cursor \
      libwayland-egl \
      libxkbcommon \
      mesa-libGL \
      mesa-libEGL \
    && dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      reinstall \
      fontconfig \
      freetype \
      expat \
      libuuid \
      libpng \
      zlib \
      bzip2-libs \
      libX11 \
      libX11-xcb \
      libXrender \
      libXcursor \
      libXi \
      libxcb \
      libXau \
      libXext \
      libXfixes \
      libXrandr \
      libXinerama \
      libXxf86vm \
      libwayland-client \
      libwayland-cursor \
      libwayland-egl \
      libxkbcommon \
      mesa-libGL \
      mesa-libEGL \
    && dnf clean all

# The restore specs name explicit NEVRAs bound to the installed set of the
# pinned base image: `rpm -q` expansion keeps every package deliberate and
# reviewable without a version literal that silently rots when EL8 publishes
# a point release. libxkbcommon-x11 must match its sibling libxkbcommon
# (same source rpm), so its spec derives from the installed V-R. A missing
# package fails the `rpm -q` probe loudly instead of expanding to nothing.
RUN rpm -q libX11-common libxcb libxcb-devel libxkbcommon \
    && rpm --root=/opt/meshrix-sysroot-${CROSS_ARCH} -q \
      libX11-common libxcb libxcb-devel libxkbcommon \
    && dnf -y --setopt=tsflags= reinstall \
      $(rpm -q libX11-common libxcb) \
    && dnf -y --enablerepo=powertools --setopt=tsflags= install \
      $(rpm -q libxkbcommon | sed 's/^libxkbcommon-/libxkbcommon-x11-/') \
      $(rpm -q libxkbcommon | sed 's/^libxkbcommon-/libxkbcommon-x11-devel-/') \
    && dnf -y --setopt=tsflags= reinstall \
      $(rpm -q libxcb-devel) \
    && dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      reinstall \
      $(rpm --root=/opt/meshrix-sysroot-${CROSS_ARCH} -q libX11-common libxcb) \
    && dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --enablerepo=powertools \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      install \
      $(rpm --root=/opt/meshrix-sysroot-${CROSS_ARCH} -q libxkbcommon \
        | sed 's/^libxkbcommon-/libxkbcommon-x11-/') \
      $(rpm --root=/opt/meshrix-sysroot-${CROSS_ARCH} -q libxkbcommon \
        | sed 's/^libxkbcommon-/libxkbcommon-x11-devel-/') \
    && dnf -y --installroot=/opt/meshrix-sysroot-${CROSS_ARCH} \
      --forcearch=${CROSS_ARCH} \
      --releasever=8 \
      --setopt=install_weak_deps=False \
      --setopt=tsflags=noscripts \
      reinstall \
      $(rpm --root=/opt/meshrix-sysroot-${CROSS_ARCH} -q libxcb-devel) \
    && dnf clean all
