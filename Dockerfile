# syntax=docker/dockerfile:1
# pulzr-codec: the engine (QuickJS for wasm32-wasip1), its Wizer snapshot and
# the service, in one build. The runtime image holds the binary and
# engine.wasm beside it, and nothing else.
FROM rust:1.100-bookworm AS build
# bindgen (rquickjs-sys) needs libclang; rquickjs-sys fetches wasi-sdk itself.
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-wasip1 wasm32-unknown-unknown
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/engine/target,id=engine-target \
    --mount=type=cache,target=/src/target,id=host-target \
    cd engine && cargo build --release && cd .. \
 && cargo build --release --bin pulzr-codec \
 && ./target/release/pulzr-codec wizer engine/target/wasm32-wasip1/release/pulzr_js_engine.wasm /out-engine.wasm \
 && cp target/release/pulzr-codec /out-pulzr-codec

# The Rust editor's compiler (pulzr-codec build-serve, src/build.rs): rustc
# for wasm32 and the codec SDK prebuilt beside it, at the commit crates.io's
# pulzr-codec-sdk 0.2.0 was published from. `--target builder`.
FROM rust:1.100-slim-bookworm AS builder
RUN rustup target add wasm32-unknown-unknown \
 && ln -s "$(rustup which rustc)" /usr/local/bin/pulzr-rustc
ADD https://github.com/pulzar-net/pulzr-package-sdk.git#ba07207a341cb9e9ad07fbe538386da6792a3477 /opt/pulzr/sdk-src
RUN pulzr-rustc /opt/pulzr/sdk-src/codec/src/lib.rs --crate-name pulzr_codec_sdk --crate-type rlib --edition 2024 \
      --target wasm32-unknown-unknown -C opt-level=s -C panic=abort -C embed-bitcode=yes \
      -o /opt/pulzr/libpulzr_codec_sdk.rlib
COPY --from=build /out-pulzr-codec /app/pulzr-codec
ENV RUSTC=/usr/local/bin/pulzr-rustc PULZR_SDK_RLIB=/opt/pulzr/libpulzr_codec_sdk.rlib
# The image's own test: the SDK's example builds as the editor would build it.
RUN /app/pulzr-codec build /opt/pulzr/sdk-src/examples/sensor-codec/src/lib.rs
USER 65532:65532
EXPOSE 5700
ENTRYPOINT ["/app/pulzr-codec", "build-serve"]

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=build /out-pulzr-codec /app/pulzr-codec
COPY --from=build /out-engine.wasm /app/engine.wasm
EXPOSE 5600
ENTRYPOINT ["/app/pulzr-codec", "serve"]
