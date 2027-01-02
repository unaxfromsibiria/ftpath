//! Minimal FTP client over TCP: connect/login, STOR/RETR via PASV, LIST, DELE.

use log::debug;
use std::fmt;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound for reading a whole data stream to end (info files and LIST results are small):
/// a stalled server data connection must not hang the scanner or handshake forever.
const DATA_READ_TIMEOUT: Duration = Duration::from_secs(60);

// FTP reply code prefixes checked by the client.
const REPLY_GREETING: &str = "220";
const REPLY_NEED_PASSWORD: &str = "331";
const REPLY_LOGIN_OK: &str = "230";
const REPLY_FILE_ACTION_OK: &str = "250";
const REPLY_TRANSFER_COMPLETE: &str = "226";
const REPLY_PASSIVE_MODE: &str = "227";
const REPLY_DATA_OPEN: &str = "150";
const REPLY_TRANSFER_STARTING: &str = "125";
const REPLY_FILE_UNAVAILABLE: &str = "550";

// PASV port is encoded as two bytes: high * 256 + low.
const PASV_PORT_FACTOR: u16 = 256;

#[derive(Debug)]
pub enum FtpError {
    Io(std::io::Error),
    Timeout,
    Protocol(String),
    NotFound(String),
}

impl fmt::Display for FtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "FTP I/O error: {}", err),
            Self::Timeout => write!(f, "FTP operation timed out"),
            Self::Protocol(msg) => write!(f, "FTP protocol error: {}", msg),
            Self::NotFound(path) => write!(f, "FTP file not found: {}", path),
        }
    }
}

impl std::error::Error for FtpError {}

impl From<std::io::Error> for FtpError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl FtpError {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

/// True when a completion reply signals transfer success (226 or 250).
pub fn is_transfer_ok(reply: &str) -> bool {
    reply.starts_with(REPLY_TRANSFER_COMPLETE) || reply.starts_with(REPLY_FILE_ACTION_OK)
}

/// Parse the IP and port from a PASV reply line like "227 Entering Passive Mode (127,0,0,1,195,80)".
pub fn parse_pasv_addr(line: &str) -> Result<SocketAddr, FtpError> {
    let start = line.find('(').ok_or_else(|| FtpError::Protocol("no '(' in PASV reply".into()))?;
    let end = line.find(')').ok_or_else(|| FtpError::Protocol("no ')' in PASV reply".into()))?;
    let parts: Vec<&str> = line[start + 1..end].split(',').collect();
    if parts.len() != 6 {
        return Err(FtpError::Protocol(format!("expected 6 comma-separated values, got {}", parts.len())));
    }
    let ip = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
    let port: u16 = parts[4].parse().map_err(|_| FtpError::Protocol("invalid port in PASV".into()))?;
    let port_hi: u16 = parts[5].parse().map_err(|_| FtpError::Protocol("invalid port hi in PASV".into()))?;
    let full_port = port * PASV_PORT_FACTOR + port_hi;
    ip.parse::<std::net::IpAddr>().map_err(
        |err| FtpError::Protocol(format!("invalid IP in PASV: {}", err))
    ).map(|ip| SocketAddr::new(ip, full_port))
}

/// Read a data stream to end under DATA_READ_TIMEOUT; Err(Timeout) when the server stalls mid-transfer.
async fn read_data_to_end(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), FtpError> {
    match timeout(DATA_READ_TIMEOUT, stream.read_to_end(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(err)) => Err(FtpError::Io(err)),
        Err(_) => Err(FtpError::Timeout),
    }
}

/// Owns a TCP connection to the FTP server control channel.
pub struct FtpClient {
    reader: BufReader<OwnedReadHalf>,
    writer: BufWriter<OwnedWriteHalf>,
}

impl FtpClient {
    /// Connect to the FTP server and read the greeting (220).
    pub async fn connect(host: &str, port: u16) -> Result<Self, FtpError> {
        let addr = format!("{}:{}", host, port);
        debug!("FTP connecting to {}", addr);
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr)).await.map_err(
            |_| FtpError::Timeout
        )?.map_err(FtpError::Io)?;
        // Tunnel traffic is latency-bound small frames; Nagle would add ~40 ms stalls.
        stream.set_nodelay(true).map_err(FtpError::Io)?;
        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: BufWriter::new(write_half),
        };
        let greeting = client.read_reply().await?;
        if !greeting.starts_with(REPLY_GREETING) {
            return Err(FtpError::Protocol(format!("unexpected greeting: {}", greeting)));
        }
        Ok(client)
    }

    /// Authenticate with USER/PASS. Expects 331 after USER, 230 after PASS.
    pub async fn login(&mut self, user: &str, pass: &str) -> Result<(), FtpError> {
        self.send_command(&format!("USER {}", user)).await?;
        let reply = self.read_reply().await?;
        if !reply.starts_with(REPLY_NEED_PASSWORD) {
            return Err(FtpError::Protocol(format!("USER rejected: {}", reply)));
        }
        self.send_command(&format!("PASS {}", pass)).await?;
        let reply = self.read_reply().await?;
        if !reply.starts_with(REPLY_LOGIN_OK) {
            return Err(FtpError::Protocol(format!("PASS rejected: {}", reply)));
        }
        Ok(())
    }

    /// Upload bytes to the given path via STOR + PASV.
    pub async fn store_bytes(&mut self, path: &str, data: &[u8]) -> Result<(), FtpError> {
        let mut stream = self.open_data_channel("STOR", path).await?;
        stream.write_all(data).await?;
        stream.shutdown().await?;
        drop(stream);
        let reply = self.read_reply().await?;
        if !is_transfer_ok(&reply) {
            return Err(FtpError::Protocol(format!("STOR failed: {}", reply)));
        }
        Ok(())
    }

    /// Download bytes from the given path via RETR + PASV.
    pub async fn retrieve_bytes(&mut self, path: &str) -> Result<Vec<u8>, FtpError> {
        let mut stream = self.open_data_channel("RETR", path).await?;
        let mut buf = Vec::new();
        read_data_to_end(&mut stream, &mut buf).await?;
        drop(stream);
        let reply = self.read_reply().await?;
        if !is_transfer_ok(&reply) {
            // libunftp sends a second line with the storage error; map 550 to NotFound.
            if reply.starts_with(REPLY_FILE_UNAVAILABLE) {
                return Err(FtpError::NotFound(path.to_string()));
            }
            return Err(FtpError::Protocol(format!("RETR failed: {}", reply)));
        }
        Ok(buf)
    }

    /// Open a RETR data channel and return the raw stream; drop it, then call drain_reply.
    pub async fn open_retr_stream(&mut self, path: &str) -> Result<TcpStream, FtpError> {
        self.open_data_channel("RETR", path).await
    }

    /// Open a long-lived STOR data channel; write frames into it, then shutdown+drop and drain_reply.
    pub async fn open_stor_stream(&mut self, path: &str) -> Result<TcpStream, FtpError> {
        self.open_data_channel("STOR", path).await
    }

    /// Consume the pending completion reply of a dropped transfer; Err on control-channel failure.
    pub async fn drain_reply(&mut self) -> Result<String, FtpError> {
        self.read_reply().await
    }

    /// List directory contents via LIST + PASV. Returns raw listing lines.
    pub async fn list_dir(&mut self, path: &str) -> Result<Vec<String>, FtpError> {
        let mut stream = self.open_data_channel("LIST", path).await?;
        let mut buf = Vec::new();
        read_data_to_end(&mut stream, &mut buf).await?;
        drop(stream);
        let reply = self.read_reply().await?;
        if !is_transfer_ok(&reply) {
            return Err(FtpError::Protocol(format!("LIST failed: {}", reply)));
        }
        let text = String::from_utf8_lossy(&buf);
        Ok(text.lines().map(|l| l.to_string()).collect())
    }

    /// Delete a file on the server.
    pub async fn delete(&mut self, path: &str) -> Result<(), FtpError> {
        self.send_command(&format!("DELE {}", path)).await?;
        let reply = self.read_reply().await?;
        if !reply.starts_with(REPLY_FILE_ACTION_OK) && !reply.starts_with(REPLY_TRANSFER_COMPLETE) {
            if reply.starts_with(REPLY_FILE_UNAVAILABLE) {
                return Err(FtpError::NotFound(path.to_string()));
            }
            return Err(FtpError::Protocol(format!("DELE failed: {}", reply)));
        }
        Ok(())
    }

    /// Open a data channel for the command and path; caller drops the stream to signal EOF.
    async fn open_data_channel(&mut self, cmd: &str, path: &str) -> Result<TcpStream, FtpError> {
        // Enter passive mode
        self.send_command("PASV").await?;
        let reply = self.read_reply().await?;
        if !reply.starts_with(REPLY_PASSIVE_MODE) {
            return Err(FtpError::Protocol(format!("PASV failed: {}", reply)));
        }
        let data_addr = parse_pasv_addr(&reply)?;
        debug!("FTP PASV address: {}", data_addr);
        // Connect to the data channel
        let data_stream = timeout(
            CONNECT_TIMEOUT, TcpStream::connect(data_addr)
        ).await.map_err(|_| FtpError::Timeout)?.map_err(FtpError::Io)?;
        // Same rationale as the control connection: small framed writes per record.
        data_stream.set_nodelay(true).map_err(FtpError::Io)?;
        // Issue the transfer command
        self.send_command(&format!("{} {}", cmd, path)).await?;
        let reply = self.read_reply().await?;
        if !reply.starts_with(REPLY_DATA_OPEN) && !reply.starts_with(REPLY_TRANSFER_STARTING) {
            if reply.starts_with(REPLY_FILE_UNAVAILABLE) {
                return Err(FtpError::NotFound(path.to_string()));
            }
            return Err(FtpError::Protocol(format!("{} failed: {}", cmd, reply)));
        }

        Ok(data_stream)
    }

    /// Send a command line (CRLF-terminated).
    async fn send_command(&mut self, cmd: &str) -> Result<(), FtpError> {
        debug!("FTP >>> {}", cmd);
        self.writer.write_all(cmd.as_bytes()).await?;
        self.writer.write_all(b"\r\n").await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Read a single FTP reply line. Handles multi-line replies (code followed by space then text).
    async fn read_reply(&mut self) -> Result<String, FtpError> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = timeout(
                REPLY_TIMEOUT, self.reader.read_line(&mut line)
            ).await.map_err(|_| FtpError::Timeout)?.map_err(FtpError::Io)?;
            if n == 0 {
                return Err(FtpError::Protocol("connection closed while reading reply".into()));
            }
            let trimmed = line.trim_end();
            debug!("FTP <<< {}", trimmed);
            // Multi-line: first line ends with "-", last with space after 3-digit code.
            if trimmed.len() >= 4 && trimmed.as_bytes()[3] == b' ' {
                return Ok(trimmed.to_string());
            }
            if trimmed.len() < 4 || !trimmed.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
                return Err(FtpError::Protocol(format!("malformed reply: {}", trimmed)));
            }
            // Continuation line: keep reading until we get the final line.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Mock FTP server that responds to commands dynamically.
    struct MockFtpServer {
        addr: SocketAddr,
        handle: tokio::task::JoinHandle<()>,
    }

    impl MockFtpServer {
        async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"220 mock FTP ready\r\n").await.unwrap();
                let mut buf = [0u8; 1024];
                loop {
                    let n = match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    let received = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                    debug!("Mock FTP <<< {}", received);
                    let upper = received.to_uppercase();
                    if upper.starts_with("USER") {
                        stream.write_all(b"331 need password\r\n").await.unwrap();
                    } else if upper.starts_with("PASS") {
                        stream.write_all(b"230 login ok\r\n").await.unwrap();
                    } else if upper.starts_with("PASV") {
                        stream.write_all(b"227 Entering Passive Mode (127,0,0,1,4,2)\r\n").await.unwrap();
                    } else if upper.starts_with("DELE") {
                        stream.write_all(b"250 delete ok\r\n").await.unwrap();
                    } else if upper.starts_with("QUIT") {
                        stream.write_all(b"221 bye\r\n").await.unwrap();
                        break;
                    } else {
                        stream.write_all(b"500 unknown command\r\n").await.unwrap();
                    }
                }
            });
            Self { addr, handle }
        }
    }

    impl Drop for MockFtpServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    #[tokio::test]
    async fn test_parse_pasv_addr_valid() {
        let line = "227 Entering Passive Mode (192,168,1,100,200,50)";
        let addr = parse_pasv_addr(line).unwrap();
        assert_eq!(addr.ip().to_string(), "192.168.1.100");
        assert_eq!(addr.port(), 200 * 256 + 50);
    }

    #[tokio::test]
    async fn test_parse_pasv_addr_invalid() {
        assert!(parse_pasv_addr("227 bad").is_err());
        assert!(parse_pasv_addr("227 (1,2,3)").is_err());
    }

    #[tokio::test]
    async fn test_connect_and_login() {
        let server = MockFtpServer::start().await;
        let mut client = FtpClient::connect(&server.addr.ip().to_string(), server.addr.port()).await.unwrap();
        client.login("testuser", "testpass").await.unwrap();
    }

    #[tokio::test]
    async fn test_delete_not_found() {
        let err = FtpError::NotFound("/missing/file".to_string());
        assert!(err.is_not_found());
        assert!(!FtpError::Protocol("x".into()).is_not_found());
    }

    #[test]
    fn test_is_transfer_ok_codes() {
        assert!(is_transfer_ok("226 Transfer complete"));
        assert!(is_transfer_ok("250 OK"));
        assert!(!is_transfer_ok("450 File not found"));
        assert!(!is_transfer_ok("550 File not found"));
    }

    #[tokio::test]
    async fn test_delete_success() {
        let server = MockFtpServer::start().await;
        let mut client = FtpClient::connect(&server.addr.ip().to_string(), server.addr.port()).await.unwrap();
        client.login("u", "p").await.unwrap();
        client.delete("/some/path.dat").await.unwrap();
    }
}