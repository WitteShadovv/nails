# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The image ClusterFuzzLite builds the fuzz targets in: OSS-Fuzz's Rust
# builder (clang, libFuzzer and cargo-fuzz), pinned by digest, with the
# toolchain rust-toolchain.toml pins and this repository's source. The
# builder's own nightly is older than the workspace's Rust version.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:354cda6dc7148d929573b70399280ca2ae7768ddd1cf9b6bca4872e5e361ec2d
COPY . $SRC/nails
WORKDIR $SRC/nails
RUN rustup toolchain install "$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)" --profile minimal
COPY .clusterfuzzlite/build.sh $SRC/
