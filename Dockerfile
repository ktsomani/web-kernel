# Live Inspector API (`web-kernel serve`): docker build -t web-kernel-inspect .
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --features serve -p drum-frontier

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 inspect
# The crate's binary is drum-frontier; in this image it is web-kernel.
COPY --from=build /src/target/release/drum-frontier /usr/local/bin/web-kernel
USER inspect
ENV PORT=8080 ENABLE_CDP=false
EXPOSE 8080
# No Node or Chromium here, so CDP stays off and a 512 MB machine never
# runs a browser. The signing key comes from the INSPECT_SIGN_KEY_PEM
# secret, never the image.
CMD ["web-kernel", "serve", "--bind", "0.0.0.0"]
