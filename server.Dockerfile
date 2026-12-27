FROM rust:1-trixie AS builder
WORKDIR /usr/src/ftpath
COPY . .
RUN cargo build --release --locked
FROM debian:trixie-slim
WORKDIR /opt/ftpath
COPY --from=builder /usr/src/ftpath/target/release/ftpath .
ENV SERVER=1
CMD ["./ftpath"]
