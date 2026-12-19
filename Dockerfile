# Live Inspector API (drum-frontier serve). Build: docker build -t inspect .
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
COPY --from=build /src/target/release/drum-frontier /usr/local/bin/drum-frontier
USER inspect
EXPOSE 8080
# The signing key comes from the INSPECT_SIGN_KEY_PEM secret, never the image.
CMD ["drum-frontier", "serve", "--bind", "0.0.0.0", "--port", "8080", "--trust-fly-client-ip"]
