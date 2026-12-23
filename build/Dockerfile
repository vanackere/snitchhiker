# The image of scripts/build-reproducible.sh: what goes into a build is pinned here, in rust-toolchain.toml and in
# Cargo.lock.
#
# Ubuntu 22.04 for its glibc (2.35), the oldest the binaries support. The packages come from Ubuntu's snapshot service
# as they were at SNAPSHOT: the same versions whenever the image is built.
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

ARG SNAPSHOT=20261220T000000Z
ARG RUSTUP_VERSION=1.29.0

# The base image has no CA certificates, and the snapshot service is HTTPS only.
ADD --checksum=sha256:e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12 \
    https://curl.se/ca/cacert-2026-12-03.pem /etc/ssl/certs/ca-certificates.crt

RUN set -eu; \
    chmod 644 /etc/ssl/certs/ca-certificates.crt; \
    export DEBIAN_FRONTEND=noninteractive; \
    for suite in jammy jammy-updates jammy-security; do \
      echo "deb https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT} ${suite} main universe"; \
    done > /etc/apt/sources.list; \
    apt-get update -qq --error-on=any; \
    apt-get install -y -qq --no-install-recommends \
      build-essential ca-certificates clang cmake curl libbpf-dev libfontconfig-dev libfreetype-dev \
      libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev linux-libc-dev pkg-config; \
    rm -rf /var/lib/apt/lists/*

# rustup checks the toolchain it downloads against the channel's manifest; rustup itself is checked here.
COPY rust-toolchain.toml /tmp/toolchain/
RUN set -eu; \
    case "$(uname -m)" in \
      x86_64) sha256=4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10 ;; \
      aarch64) sha256=9732d6c5e2a098d3521fca8145d826ae0aaa067ef2385ead08e6feac88fa5792 ;; \
    esac; \
    cd /tmp/toolchain; \
    curl -fsSLO "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/$(uname -m)-unknown-linux-gnu/rustup-init"; \
    echo "${sha256}  rustup-init" | sha256sum -c -; \
    chmod +x rustup-init; \
    export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo; \
    ./rustup-init -y -q --no-modify-path --profile minimal --default-toolchain none; \
    channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml); \
    /opt/cargo/bin/rustup toolchain install "${channel}" --profile minimal --no-self-update; \
    /opt/cargo/bin/rustup default "${channel}"; \
    # The toolchain's own cargo and rustc: through rustup they would fetch the components only development needs.
    cargo=$(/opt/cargo/bin/rustup which --toolchain "${channel}" cargo); \
    ln -s "${cargo%/*}" /opt/toolchain; \
    rm -rf /tmp/toolchain

ENV PATH=/opt/toolchain:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /work
