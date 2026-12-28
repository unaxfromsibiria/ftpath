# ftpath: FTP-based Tunnel for Connecting Services Across Clients

This is an infrastructure project that connects components: a Rust application that moves TCP and UDP traffic between named services through a custom TCP server implementing FTP. The FTP server holds no real files - it keeps in-memory transfer channels between client services, while paths describe interaction points between services on the clients. The server does not implement access to any filesystem: even with a valid login and password an attacker gets no file access, and attempts to analyze the traffic do not make reverse engineering easier.

[Someqtt](https://github.com/unaxfromsibiria/connect-you-ports/tree/main/someqtt) works well as a client-server application for forwarding infrastructure services into cloud environments, but it connects one way only - from the local client to the remote server. ftpath appeared when communication in both directions became necessary: clients publish their services and dial each other's services through the shared FTP server. Configuration styles and features are inherited from that project group and the goals are similar.

![ftpath overview](info.jpeg)

## Every client is a connection node

Each client can be a node connected to any service available to it: local sockets are published through the FTP server, peers discover them in the shared index and dial through the same channels. Clients can share (publish) services for each other - a service defined on one client becomes reachable from others as if it were local. Define named enumerations for each service: `TCP_SOCKETS='db:127.0.0.1:5432;dev-api:127.0.0.1:8080'` and matching targets on the peer side: `SERVER_TCP_TARGET='peer-db:host-in-cloud-2:5432'`. UDP sockets work the same way via `UDP_SOCKETS` / `SERVER_UDP_TARGET`.

## Advantages

- The server key (`SERVER_KEY`) is not used for exchanging data between clients - it only encrypts the published service index. Clients can unite in groups with different keys, and tunnel traffic is encrypted with per-session keys created during the handshake from the client key (`CRYPTO_KEY`).
- The implementation keeps high transfer performance thanks to Rust: framed messages over mpsc channels, no real file I/O on the server side.
- The encryption algorithms already provide post-quantum protection: if you use a Rust implementation of AES-256-GCM (e.g. the `aes-gcm` crate from the RustCrypto ecosystem) with a 32-byte key, there is no need to look for another symmetric alternative for post-quantum protection.

## Command line options

Values may be given as a separate argument (`--workers 8`) or inline (`--workers=8`). Environment variables remain the fallback source when an option is not set. See `--help` for full usage.

| Option | Description |
| --- | --- |
| `--server` | run as server (without this flag the app runs as a client) |
| `--workers <N>` | tokio worker threads; 0 or unset means auto-detect CPU cores |
| `--genkey [N]` | generate a random cipher key of N bytes in hex and exit (default: 32, AES-256); set it as `CRYPTO_KEY` on the clients |
| `--stat` | read statistics (file `STAT_FILE`, default /tmp/stat.txt; `'memory'` reads the in-process buffer) and print them as a table |
| `-h`, `--help` | print the help message with options and environment variables and exit |

## Environment variables (alphabetical)

| Variable | Description |
| --- | --- |
| `CLIENT_NAME` | client identifier name, hashed to a UUID code (default: OS host name) |
| `CRYPTO_KEY` | cipher key in hex, AES-256-GCM requires 32 bytes; generate with `--genkey` |
| `FTP_CLIENT_POOL_SIZE` | parallel FTP data channels per UDP session; 0 or unset falls back to WORKERS, then CPU cores (capped at 255); peers negotiate the smaller advertised size |
| `GREETING` | FTP server greeting banner shown on connect (default: development infrastructure) |
| `LOADING_LEVEL` | loading level: default, low, high, extremely (default: default) |
| `LOGIN` | FTP login for server auth (default: ftpath) |
| `NAMES_COLLECTION_FILE` | path to a file with custom fake file names (one per line or ';' separated); use it if you need other file names in logs for some reason |
| `PASSIVE_PORTS` | server passive port range as 'start-end' (default: 50000-59999) |
| `PASSWORD` | FTP password for server auth; exact match with the server value is required (default: empty) |
| `READ_BUFFER_SIZE` | read buffer size in bytes; below 1024 uses the loading-level default |
| `SERVER` | run as server when set to on/yes/true/ok/1, otherwise runs as a client |
| `SERVER_HOST` | listen address for the server, target host for the client (default: 0.0.0.0) |
| `SERVER_KEY` | cipher key for index.bin encryption; defaults to CRYPTO_KEY if unset |
| `SERVER_PORT` | FTP control port (default: 21) |
| `SERVER_TCP_TARGET` | target services as 'service:host:port;...' (host may be IP or domain) |
| `SERVER_UDP_TARGET` | target UDP services as 'service:host:port;...' (host may be IP or domain) |
| `STAT_FILE` | statistics file path (default: /tmp/stat.txt); use 'memory' to keep stats in process memory instead of a file |
| `STAT_SAVE_INTERVAL` | stats save interval in seconds (server default: 2, client default: 1) |
| `STAT_SHOW_INTERVAL` | stats display interval in seconds (default: 180) |
| `TCP_SOCKETS` | local listening sockets as 'service:ip:port;...' |
| `UDP_CONNECTION_IDLE_LIMIT` | idle timeout for a UDP peer session in seconds (default: 120); the side that times out sends a quit marker and closes the session |
| `UDP_SOCKETS` | local listening UDP sockets as 'service:ip:port;...' |
| `WORKERS` | tokio worker threads; 0 or unset means auto-detect CPU cores |

## Creating examples with make

To create ready-to-run docker compose files, use (from the project root):

```bash
make infra   # generates infra/docker-compose-server.yaml and infra/docker-compose-client.yaml
```

The command fills in fresh keys: `SERVER_KEY` is shared by the server and clients (it encrypts index.bin), `CRYPTO_KEY` is client-side, and the FTP login/password are generated consistently for both sides. Edit the printed lines you need (server address, targets), then run:

```bash
cd infra
docker compose -f docker-compose-server.yaml up -d --build
docker compose -f docker-compose-client.yaml up -d --build
```

## UDP channel pool

Each UDP peer session bridges datagrams over a pool of parallel FTP data channels (`FTP_CLIENT_POOL_SIZE`, default CPU cores, capped at 255). Outbound datagrams are distributed round-robin across STOR channels under per-member index subdirectories (`/<channel dir>/<idx2>/<name>`); every member owns its control connections because libunftp serializes transfers per control connection. Peers advertise their pool size in the handshake and use the smaller value. TCP services stay single-channel to preserve byte order (measured ~13 Mb/s through a single TCP tunnel channel vs ~37 Mb/s with the default UDP pool). Measured with `make test-throughput`: total bitrate grows from ~12 Mb/s (pool 1) to ~38 Mb/s (default pool of 12).

## Kernel UDP buffers on tunnel hosts

ftpath's UDP sockets use kernel default receive buffers (~208 KiB on typical hosts). Under bursty load a session can overflow them; the tunnel protocol has no retransmission, so dropped datagrams stall the exchange until the idle timeout. Measured by `make test-throughput`: with the default window (8 records) runs are clean; larger windows drop datagrams (`RcvbufErrors`/`InErrors` in `/proc/net/snmp`) and stall. On real networks the same defaults keep UDP throughput well below TCP; raising them is the first tuning step.

These keys are host-wide, not namespaced, so per-container `sysctls:` do not cover them - set them on every host that runs ftpath clients:

```bash
sudo sysctl -w net.core.rmem_default=8388608 net.core.rmem_max=8388608
sudo sysctl -w net.core.wmem_default=4194304 net.core.wmem_max=4194304
```

Persist in `/etc/sysctl.d/`. Buffers grow on demand, so the cost is only for sockets that actually queue data. The keys apply live (no docker daemon restart), but existing sockets keep their old buffers - restart the ftpath client containers afterwards. Verify with `make test-throughput`: a larger `THROUGHPUT_WINDOW` should then complete without stalls.

## Build and tests

From the project root:

```bash
cargo run -- --help      # options and environment variables reference
cargo test               # unit tests
```

Integration tests live in `integration_tests/` (python, requirements.txt): `make test`, `make test-restart`, `make test-disconnect`, `make test-udp`, `make test-throughput`. Logs of each run are kept in `integration_tests/logs/run-<date-time>/`.

## LLM-assisted development

The local model Qwen4 35B was used during development, working through clearly formulated tasks one by one. Even so, I still strive to keep the code easy to read and comfortable for humans.
