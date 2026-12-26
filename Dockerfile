# Build environment for Gallium: Rust (version pinned in rust-toolchain.toml),
# zig as cross C compiler/linker and the macOS SDK, all from the cargo-zigbuild
# image (pinned by digest). Builds macOS, Linux and Windows binaries; nothing
# is installed on the host.
FROM ghcr.io/rust-cross/cargo-zigbuild@sha256:ea4ead607c097ff56803a672b2c6516ae231fa104fe75002b21c44865e4756b5

# Install the pinned toolchain, its components and every cross target.
COPY rust-toolchain.toml /tmp/toolchain/
RUN cd /tmp/toolchain && rustup toolchain install && rustup show active-toolchain

# Fuzzing only (make fuzz): a pinned nightly and cargo-fuzz.
ARG FUZZ_NIGHTLY=nightly-2026-12-15
ENV FUZZ_NIGHTLY=${FUZZ_NIGHTLY}
RUN rustup toolchain install ${FUZZ_NIGHTLY} --profile minimal --component rustfmt,clippy \
 && cargo +1.100.1 install cargo-fuzz --version 0.13.1 --locked \
 && rm -rf /usr/local/cargo/registry

# Fonts for headless screenshots (make shots); rsvg-convert and
# png2icns for the macOS icons; dbus-daemon for the notification tests;
# rpm for make linux-rpm.
RUN apt-get update \
 && apt-get install -y --no-install-recommends fonts-dejavu-core fonts-noto-core fontconfig librsvg2-bin icnsutils dbus-daemon dbus-session-bus-common rpm \
 && rm -rf /var/lib/apt/lists/*

ENV SDKROOT=/opt/MacOSX11.3.sdk \
    CARGO_TARGET_DIR=/target \
    CARGO_TERM_COLOR=always
WORKDIR /src
