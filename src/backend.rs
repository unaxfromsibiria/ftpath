//! libunftp storage backend over the shared in-memory ServerState with virtual directories.

use async_trait::async_trait;
use std::{fmt::Debug, path::{Path, PathBuf}, sync::Arc, time::SystemTime};
use tokio::io::AsyncRead;
use unftp_core::{
    auth::{AuthenticationError, Authenticator, Credentials, DefaultUser, Principal},
    storage::{Error, ErrorKind, Fileinfo, Metadata, Permissions, Result as StorageResult, StorageBackend},
};

use crate::{
    server_state::{PathKind, ServerState, classify, permanent},
    settings::Settings,
};

// Permissions always shown open to everyone (no real files behind the paths).
const PERM_DIR_OPEN: u32 = 0o777;
const PERM_FILE_OPEN: u32 = 0o666;

/// Virtual metadata: only the directory flag matters; permissions are always open.
#[derive(Debug)]
pub struct ChannelMeta {
    pub is_directory: bool,
}

impl ChannelMeta {
    pub fn new(is_directory: bool) -> Self {
        Self { is_directory }
    }
}

impl Metadata for ChannelMeta {
    fn len(&self) -> u64 { 0 }
    fn is_dir(&self) -> bool { self.is_directory }
    fn is_file(&self) -> bool { !self.is_directory }
    fn is_symlink(&self) -> bool { false }
    fn modified(&self) -> StorageResult<SystemTime> { Ok(SystemTime::UNIX_EPOCH) }
    fn gid(&self) -> u32 { 0 }
    fn uid(&self) -> u32 { 0 }
    fn permissions(&self) -> Permissions {
        if self.is_directory { Permissions(PERM_DIR_OPEN) } else { Permissions(PERM_FILE_OPEN) }
    }
}

/// Storage backend sharing one ServerState across sessions (factory closure in server.rs).
#[derive(Debug)]
pub struct ChannelBackend {
    state: Arc<ServerState>,
}

impl ChannelBackend {
    pub fn new(state: Arc<ServerState>) -> Self {
        Self { state }
    }
}

#[async_trait]
impl StorageBackend<DefaultUser> for ChannelBackend {
    type Metadata = ChannelMeta;

    async fn metadata<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> StorageResult<Self::Metadata> {
        let path_str = path.as_ref().to_string_lossy();
        match classify(&path_str) {
            PathKind::Root | PathKind::ClientDir(..) | PathKind::Channel(..) => Ok(ChannelMeta::new(true)),
            _ => Err(permanent(format!("unknown path {}", path_str))),
        }
    }

    async fn list<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> StorageResult<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let entries = self.state.list_entries(&path.as_ref().to_string_lossy())?;
        let files = entries.into_iter().map(
            |(name, is_dir)| Fileinfo { path: PathBuf::from(name), metadata: ChannelMeta::new(is_dir) }
        ).collect();
        Ok(files)
    }

    async fn get<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P, _start_pos: u64) -> StorageResult<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let path_str = path.as_ref().to_string_lossy().into_owned();
        // Stored bytes (handshake info files, index.bin) are served immediately.
        if let PathKind::Channel(_, _, _, None, Some(name)) = classify(&path_str) {
            if name.starts_with("info-") {
                return Ok(Box::new(std::io::Cursor::new(self.state.get_stored(&path_str)?.to_vec())));
            }
        }
        if let PathKind::ClientDir(_, Some(name)) = classify(&path_str) {
            if name == "index.bin" {
                return Ok(Box::new(std::io::Cursor::new(self.state.get_stored(&path_str)?.to_vec())));
            }
        }
        self.state.open_stream(&path_str).await
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self, _user: &DefaultUser, input: R, path: P, _start_pos: u64
    ) -> StorageResult<u64> {
        self.state.put_bytes(&path.as_ref().to_string_lossy(), input).await
    }

    async fn del<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> StorageResult<()> {
        self.state.del_path(&path.as_ref().to_string_lossy())
    }

    async fn mkd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> StorageResult<()> {
        Ok(()) // virtual dirs are created implicitly by channel operations
    }

    async fn rename<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _from: P, _to: P) -> StorageResult<()> {
        Err(Error::from(ErrorKind::CommandNotImplemented))
    }

    async fn rmd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> StorageResult<()> {
        Ok(()) // transfers are destroyed via DELE of info files or the idle sweep
    }

    async fn cwd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, _path: P) -> StorageResult<()> {
        Ok(()) // clients use absolute paths only
    }
}

/// Form-only authentication from LOGIN/PASSWORD settings: exact match required, no anonymous access.
#[derive(Debug)]
pub struct ChannelAuth {
    login: String,
    password: String,
}

impl ChannelAuth {
    pub fn new(login: String, password: String) -> Self {
        Self { login, password }
    }

    pub fn from_settings(settings: &Settings) -> Self {
        Self::new(settings.login.clone(), settings.password.clone())
    }
}

#[async_trait]
impl Authenticator for ChannelAuth {
    async fn authenticate(&self, username: &str, creds: &Credentials) -> Result<Principal, AuthenticationError> {
        if username != self.login {
            return Err(AuthenticationError::BadUser);
        }
        match creds.password.as_deref() {
            Some(pass) if pass == self.password => Ok(Principal { username: username.to_string() }),
            _ => Err(AuthenticationError::BadPassword),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{DEFAULT_FTP_PORT, DEFAULT_GREETING, DEFAULT_LOGIN, DEFAULT_PASSIVE_PORTS, HostPortMap, IpPortMap, LoadingLevelEnum};
    use std::time::Duration;
    use uuid::Uuid;

    fn auth(login: &str, password: &str) -> ChannelAuth {
        ChannelAuth::new(login.to_string(), password.to_string())
    }

    #[tokio::test]
    async fn test_auth_empty_password_still_requires_login() {
        let authenticator = auth("ftpath", "");
        // Matching login with an empty password is accepted.
        let user = authenticator.authenticate("ftpath", &Credentials::from("")).await.unwrap();
        assert_eq!(user.username, "ftpath");
        // Anonymous or any other user is rejected even when the password is empty.
        assert!(matches!(authenticator.authenticate("anonymous", &Credentials::from("x")).await, Err(AuthenticationError::BadUser)));
    }

    #[tokio::test]
    async fn test_auth_matching_credentials() {
        let authenticator = auth("ftpath", "secret");
        let user = authenticator.authenticate("ftpath", &Credentials::from("secret")).await.unwrap();
        assert_eq!(user.username, "ftpath");
    }

    #[tokio::test]
    async fn test_auth_wrong_password_and_user() {
        let authenticator = auth("ftpath", "secret");
        assert!(matches!(authenticator.authenticate("ftpath", &Credentials::from("bad")).await, Err(AuthenticationError::BadPassword)));
        assert!(matches!(authenticator.authenticate("other", &Credentials::from("secret")).await, Err(AuthenticationError::BadUser)));
    }

    fn test_state() -> Arc<ServerState> {
        let settings = Settings {
            is_server: true,
            server_host: String::new(),
            server_port: DEFAULT_FTP_PORT,
            login: DEFAULT_LOGIN.to_string(),
            password: String::new(),
            greeting: DEFAULT_GREETING.to_string(),
            passive_ports: DEFAULT_PASSIVE_PORTS,
            workers: 0,
            ftp_pool_size: 0,
            buffer_size: 1024,
            stat_delay: Duration::from_secs(0),
            stat_save_iter: Duration::from_secs(0),
            stat_filepath: String::new(),
            cipher_key: String::new(),
            server_key: String::new(),
            loading_level: LoadingLevelEnum::Default,
            client_name: Uuid::new_v4(),
            tcp_sockets: IpPortMap::new(),
            tcp_targets: HostPortMap::new(),
            udp_sockets: IpPortMap::new(),
            udp_targets: HostPortMap::new(),
            udp_idle_limit: Duration::from_secs(120),
        };
        Arc::new(ServerState::new(Uuid::new_v4(), &settings))
    }

    #[tokio::test]
    async fn test_backend_list_root_has_info_file() {
        let backend = ChannelBackend::new(test_state());
        let infos = backend.list(&DefaultUser, Path::new("/")).await.unwrap();
        assert_eq!(infos.len(), 1);
        assert!(infos[0].path.to_string_lossy().starts_with("info-"));
        assert!(!infos[0].metadata.is_dir());
    }

    #[tokio::test]
    async fn test_backend_unknown_path_errors() {
        let backend = ChannelBackend::new(test_state());
        assert!(backend.metadata(&DefaultUser, Path::new("/zzz")).await.is_err());
        assert!(backend.list(&DefaultUser, Path::new("/unknown-channel-dir/")).await.is_err());
    }
}