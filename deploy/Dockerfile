# check=skip=SecretsUsedInArgOrEnv
# (The key file's setting names where the key is, and holds no key.)
#
# The host as one image: a static splint-host and the reserved names, on a base with no shell and no
# package manager, run as a user without admin rights. deploy/compose.yml builds it from this checkout,
# and so does, from the checkout's top folder:
#
#   docker build -f deploy/Dockerfile .
#
# Each base is pinned by digest, so a build takes the image named here and nothing a tag points at
# later. The Rust image is the version packages/rust-toolchain.toml names, on musl, so the program
# needs no C library from the image it runs on.
FROM rust:1.90.0-alpine3.22@sha256:b4b54b176a74db7e5c68fdfe6029be39a02ccbcfe72b6e5a3e18e2c61b57ae26 AS build
# Headers for the C in the crypto libraries.
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY packages packages
# The caches outlive a build on this machine, so an upgrade compiles only what changed.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/packages/target \
    cd packages && cargo build --release --locked -p host && \
    install -D -m 755 target/release/host /out/usr/local/bin/splint-host
# The state folder, made here as the base has no shell to make it, private to the user the host runs
# as. A named volume mounted there starts as a copy of it, so it's the host's own from the first start.
RUN install -d -m 700 -o 65532 -g 65532 /out/var/lib/splint

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# Copied whole, as a folder copied alone would lose its owner and mode.
COPY --from=build /out/ /
COPY deploy/reserved-names /etc/splint/reserved-names
# The host key's folder holds its ID, the key its accounts' keys are sealed under and the files on
# messages too, so the one volume keeps all of them.
ENV SPLINT_HOST_KEY_FILE=/var/lib/splint/host.key \
    SPLINT_RESERVED_NAMES=/etc/splint/reserved-names \
    NO_COLOR=1
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/splint-host"]
