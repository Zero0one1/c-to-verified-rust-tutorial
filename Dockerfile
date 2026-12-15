# Tutorial environment: "Safe, Then Secure: C to Verified Rust" — insecure
# safe-Rust translations of C, and Verus proofs that rule the harm out.
#
# This image holds ONLY the tools: gcc and Python (the C program and the exploit
# scripts), Rust, and Verus, at the exact versions the exercises were tested
# with. The exercises are NOT copied in: bind-mount them, so you edit with your
# own editor on the host and run the checks in the container.
#
# Build (from this directory; a few minutes, needs network once):
#     docker build -t safe-then-secure .
#
# Work on the exercises:
#     docker run --rm -it -v "$PWD/exercises:/work" safe-then-secure
#     # then, inside:  cd ex1-heartbleed && ./check.sh part1
#
# Base: the official Rust image (Docker Official Image). rust 1.95 is the
# toolchain this Verus release was built against; it also ships gcc.
# The Verus release is x86-64 only, so the platform is pinned: on Apple Silicon
# the image runs under emulation (slower, but works).
FROM --platform=linux/amd64 rust:1.95-slim-bookworm

ARG VERUS_VERSION=0.2026.05.31.5dd6d83
ARG VERUS_URL=https://github.com/verus-lang/verus/releases/download/release/${VERUS_VERSION}/verus-${VERUS_VERSION}-x86-linux.zip

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 curl unzip ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Verus (verus + cargo-verus) under /opt/verus/current, on PATH.
RUN curl -fsSL "${VERUS_URL}" -o /tmp/verus.zip \
 && mkdir -p /opt/verus \
 && unzip -q /tmp/verus.zip -d /opt/verus \
 && rm /tmp/verus.zip \
 && ln -s "$(dirname "$(find /opt/verus -name verus -type f | head -1)")" /opt/verus/current \
 && chmod -R a+rX /opt/verus
ENV PATH=/opt/verus/current:$PATH

# A cargo home the non-root user can write to, pre-filled with the exercises'
# crate dependencies (vstd for Part 2), so checks later run without network.
ENV CARGO_HOME=/opt/cargo-home
COPY exercises/ex1-heartbleed/part2/Cargo.toml exercises/ex1-heartbleed/part2/Cargo.lock /opt/prefetch/ex1/
COPY exercises/ex2-libxml2/part2/Cargo.toml exercises/ex2-libxml2/part2/Cargo.lock /opt/prefetch/ex2/
RUN for d in /opt/prefetch/ex1 /opt/prefetch/ex2; do \
        mkdir -p $d/src && touch $d/src/lib.rs $d/src/server.rs \
     && cargo fetch --manifest-path $d/Cargo.toml || exit 1; \
    done \
 && rm -rf /opt/prefetch \
 && verus --version

# Run as uid 1000 so files written into the bind mount stay owned by you.
RUN groupadd -g 1000 student \
 && useradd -m -u 1000 -g 1000 -s /bin/bash student \
 && chown -R 1000:1000 /opt/cargo-home
USER 1000:1000
WORKDIR /work
CMD ["bash"]
