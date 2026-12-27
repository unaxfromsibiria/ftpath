FROM rust:1-trixie AS builder
WORKDIR /usr/src/ftpath
COPY . .
RUN cargo build --release --locked
FROM debian:trixie-slim
RUN useradd -m -s /bin/bash appuser
WORKDIR /home/appuser
COPY --from=builder /usr/src/ftpath/target/release/ftpath .
USER appuser
CMD ["./ftpath"]
