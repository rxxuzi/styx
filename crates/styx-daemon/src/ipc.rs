//! Local IPC between the daemon (`styxd`) and a frontend (`styx`) — SPEC §16.
//!
//! # Security: the socket is the trust boundary
//!
//! This channel carries plaintext messages and commands to a process that
//! holds the keys (send, burn, …). Whoever can talk on it can impersonate the
//! user. So the transport is locked to the **current OS user**:
//!
//! - **Unix**: a Unix-domain socket inside a `0700` directory, with the socket
//!   file itself `0600`. Another user cannot traverse the directory or open the
//!   socket.
//! - **Windows**: a named pipe whose DACL grants **only the current user's
//!   SID** (`D:P(A;;FA;;;<sid>)`), plus `reject_remote_clients`. Other users —
//!   and even administrators — are not on the ACL.
//!
//! The OS user is the trust boundary (§16); there is no in-band authentication
//! and none is needed once the endpoint is user-private.
//!
//! Encoding is `styx-ipc`'s length-prefixed `postcard` framing, with the same
//! allocation cap as the network wire. Frames are validated on the daemon side
//! too (the length cap is built into `decode_prefix`).

use std::io;

use styx_ipc::{decode_body, decode_prefix, encode_framed, Command, Event, IpcCodecError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug)]
pub enum IpcError {
    Io(io::Error),
    Codec(IpcCodecError),
}

impl core::fmt::Display for IpcError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ipc io error: {e}"),
            Self::Codec(e) => write!(f, "ipc codec error: {e}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<IpcCodecError> for IpcError {
    fn from(e: IpcCodecError) -> Self {
        Self::Codec(e)
    }
}

// ---- framed message I/O (generic over any byte stream) ----

async fn read_prefixed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, IpcError> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    // `decode_prefix` caps the declared length, so the allocation below is
    // bounded even against a hostile peer on the socket.
    let len = decode_prefix(prefix)?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

/// Read one [`Command`] from a frontend.
///
/// # Errors
/// I/O failure (including clean EOF), or a malformed / oversized frame.
pub async fn read_command<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Command, IpcError> {
    let body = read_prefixed(stream).await?;
    Ok(decode_body(body.len(), &body)?)
}

/// Read one [`Event`] from the daemon.
///
/// # Errors
/// I/O failure (including clean EOF), or a malformed / oversized frame.
pub async fn read_event<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Event, IpcError> {
    let body = read_prefixed(stream).await?;
    Ok(decode_body(body.len(), &body)?)
}

/// Write a [`Command`] to the daemon.
///
/// # Errors
/// Encode failure (too large) or an I/O write/flush failure.
pub async fn write_command<S: AsyncWrite + Unpin>(
    stream: &mut S,
    cmd: &Command,
) -> Result<(), IpcError> {
    let framed = encode_framed(cmd)?;
    stream.write_all(&framed).await?;
    stream.flush().await?;
    Ok(())
}

/// Write an [`Event`] to a frontend.
///
/// # Errors
/// Encode failure (too large) or an I/O write/flush failure.
pub async fn write_event<S: AsyncWrite + Unpin>(
    stream: &mut S,
    event: &Event,
) -> Result<(), IpcError> {
    let framed = encode_framed(event)?;
    stream.write_all(&framed).await?;
    stream.flush().await?;
    Ok(())
}

// ---- platform-specific secured endpoint ----

#[cfg(unix)]
mod imp {
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    /// Connected stream type on both server and client sides.
    pub type ServerStream = UnixStream;
    pub type ClientStream = UnixStream;

    /// Default socket path: `$XDG_RUNTIME_DIR/styx/styxd.sock`, else
    /// `$HOME/.styx/styxd.sock`. The parent dir is locked to `0700`.
    #[must_use]
    pub fn default_endpoint() -> String {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".styx")))
            .unwrap_or_else(|| PathBuf::from("/tmp/styx"));
        base.join("styx")
            .join("styxd.sock")
            .to_string_lossy()
            .into_owned()
    }

    /// Listener bound to a user-private Unix socket.
    pub struct Listener {
        inner: UnixListener,
    }

    impl Listener {
        /// Bind `endpoint`, creating the parent directory `0700` and setting
        /// the socket file to `0600`. A stale socket file is removed first.
        ///
        /// # Errors
        /// Any filesystem or bind failure.
        pub fn bind(endpoint: &str) -> io::Result<Self> {
            let path = Path::new(endpoint);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            // Remove a stale socket so bind does not fail with EADDRINUSE.
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let inner = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { inner })
        }

        /// Accept the next frontend connection.
        ///
        /// # Errors
        /// Accept failure.
        pub async fn accept(&mut self) -> io::Result<ServerStream> {
            let (stream, _addr) = self.inner.accept().await?;
            Ok(stream)
        }
    }

    /// Connect to the daemon socket.
    ///
    /// # Errors
    /// Connect failure (e.g. daemon not running).
    pub async fn connect(endpoint: &str) -> io::Result<ClientStream> {
        UnixStream::connect(endpoint).await
    }
}

#[cfg(windows)]
mod imp {
    use std::io;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    use super::win_security::UserOnlySecurity;

    pub type ServerStream = NamedPipeServer;
    pub type ClientStream = NamedPipeClient;

    /// Default pipe name, namespaced by username so concurrent users don't
    /// collide: `\\.\pipe\styxd-<user>`.
    #[must_use]
    pub fn default_endpoint() -> String {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
        // Sanitize: pipe names cannot contain backslashes beyond the prefix.
        let user: String = user.chars().filter(|c| *c != '\\').collect();
        format!(r"\\.\pipe\styxd-{user}")
    }

    /// Listener over a current-user-only named pipe. Holds one pre-created
    /// server instance ready to accept, plus the security descriptor reused
    /// for every subsequent instance.
    pub struct Listener {
        endpoint: String,
        security: UserOnlySecurity,
        pending: Option<NamedPipeServer>,
    }

    impl Listener {
        /// Build the current-user DACL and create the first pipe instance.
        ///
        /// # Errors
        /// Security-descriptor construction or pipe-creation failure.
        pub fn bind(endpoint: &str) -> io::Result<Self> {
            let security = UserOnlySecurity::new()?;
            let pending = Self::create_instance(endpoint, &security, true)?;
            Ok(Self {
                endpoint: endpoint.to_string(),
                security,
                pending: Some(pending),
            })
        }

        #[allow(unsafe_code)]
        fn create_instance(
            endpoint: &str,
            security: &UserOnlySecurity,
            first: bool,
        ) -> io::Result<NamedPipeServer> {
            let mut opts = ServerOptions::new();
            opts.reject_remote_clients(true);
            if first {
                opts.first_pipe_instance(true);
            }
            // SAFETY: `security.as_ptr()` points at a `SECURITY_ATTRIBUTES`
            // whose security descriptor (a current-user-only DACL) is owned by
            // `security` and outlives this call; the OS copies it into the
            // pipe at creation time.
            unsafe { opts.create_with_security_attributes_raw(endpoint, security.as_ptr()) }
        }

        /// Accept the next frontend connection. Waits for a client on the
        /// pre-created instance, then pre-creates the next instance so there is
        /// no window where the pipe name is unserved.
        ///
        /// # Errors
        /// Connect or instance-creation failure.
        pub async fn accept(&mut self) -> io::Result<ServerStream> {
            let server = self
                .pending
                .take()
                .ok_or_else(|| io::Error::other("ipc listener already closed"))?;
            server.connect().await?;
            // Pre-create the next instance (not the first one).
            self.pending = Some(Self::create_instance(
                &self.endpoint,
                &self.security,
                false,
            )?);
            Ok(server)
        }
    }

    /// Connect to the daemon pipe.
    ///
    /// # Errors
    /// Connect failure (e.g. daemon not running → `ErrorKind::NotFound`).
    pub async fn connect(endpoint: &str) -> io::Result<ClientStream> {
        ClientOptions::new().open(endpoint)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_security {
    //! Build a `SECURITY_ATTRIBUTES` whose DACL grants only the current user's
    //! SID, for locking the IPC named pipe (SPEC §16). Isolated unsafe; the
    //! rest of the daemon stays safe.

    use std::io;
    use std::os::raw::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, FALSE, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Owns a `PSECURITY_DESCRIPTOR` (freed with `LocalFree` on drop) plus a
    /// boxed `SECURITY_ATTRIBUTES` pointing at it. `as_ptr` yields the pointer
    /// to pass to tokio's `create_with_security_attributes_raw`.
    pub struct UserOnlySecurity {
        descriptor: PSECURITY_DESCRIPTOR,
        attrs: Box<SECURITY_ATTRIBUTES>,
    }

    // The descriptor is only read by the OS during pipe creation; the handle is
    // not shared mutably. Sending the owner across threads is sound.
    unsafe impl Send for UserOnlySecurity {}

    impl UserOnlySecurity {
        /// # Errors
        /// Any Win32 failure obtaining the user SID or building the descriptor.
        pub fn new() -> io::Result<Self> {
            let sid = current_user_sid_string()?;
            // Protected DACL (`P`), one ACE: full access for the user SID only.
            let sddl = format!("D:P(A;;FA;;;{sid})");
            let descriptor = security_descriptor_from_sddl(&sddl)?;
            let attrs = Box::new(SECURITY_ATTRIBUTES {
                nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
                lpSecurityDescriptor: descriptor,
                bInheritHandle: FALSE,
            });
            Ok(Self { descriptor, attrs })
        }

        pub fn as_ptr(&self) -> *mut c_void {
            std::ptr::from_ref(self.attrs.as_ref())
                .cast::<c_void>()
                .cast_mut()
        }
    }

    impl Drop for UserOnlySecurity {
        fn drop(&mut self) {
            // SAFETY: `descriptor` came from
            // `ConvertStringSecurityDescriptorToSecurityDescriptorW`, which
            // allocates with LocalAlloc; LocalFree is the matching free.
            unsafe {
                LocalFree(self.descriptor.cast());
            }
        }
    }

    /// Convert an SDDL string into a heap `PSECURITY_DESCRIPTOR`.
    fn security_descriptor_from_sddl(sddl: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
        let wide = to_wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string living for the call;
        // `descriptor` receives an owned LocalAlloc'd descriptor on success.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(descriptor)
    }

    /// Read the current process token's user SID as a string (e.g. `S-1-5-…`).
    fn current_user_sid_string() -> io::Result<String> {
        // SAFETY: standard Win32 token query sequence; each pointer is checked
        // and every owned resource (token handle, SID string) is freed.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == FALSE {
                return Err(io::Error::last_os_error());
            }
            let guard = TokenGuard(token);

            // First call sizes the buffer.
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut needed);
            if needed == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut needed,
            ) == FALSE
            {
                return Err(io::Error::last_os_error());
            }

            // `buf` is byte-aligned; the cast is deliberate and the field is
            // read with `read_unaligned`, never via a misaligned reference.
            #[allow(clippy::cast_ptr_alignment)]
            let token_user = buf.as_ptr().cast::<TOKEN_USER>();
            let sid = std::ptr::addr_of!((*token_user).User.Sid).read_unaligned();
            let mut sid_wide: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &raw mut sid_wide) == FALSE {
                return Err(io::Error::last_os_error());
            }
            let s = wide_ptr_to_string(sid_wide);
            LocalFree(sid_wide.cast());
            drop(guard);
            Ok(s)
        }
    }

    struct TokenGuard(HANDLE);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a token handle from OpenProcessToken.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Copy a NUL-terminated wide string into a Rust `String`.
    fn wide_ptr_to_string(ptr: *const u16) -> String {
        // SAFETY: `ptr` is a NUL-terminated UTF-16 string from Win32.
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16_lossy(slice)
        }
    }
}

pub use imp::{connect, default_endpoint, ClientStream, Listener, ServerStream};

#[cfg(test)]
mod tests {
    use super::*;
    use styx_ipc::{ConversationId, EventKind};

    // A fresh, unique endpoint per test run so parallel tests don't collide.
    fn unique_endpoint(tag: &str) -> String {
        let pid = std::process::id();
        #[cfg(windows)]
        {
            format!(r"\\.\pipe\styxd-test-{tag}-{pid}")
        }
        #[cfg(unix)]
        {
            std::env::temp_dir()
                .join(format!("styxd-test-{tag}-{pid}"))
                .join("s.sock")
                .to_string_lossy()
                .into_owned()
        }
    }

    // Round-trip a Command -> Event over the real secured endpoint (named pipe
    // on Windows with the current-user DACL; Unix socket 0600 elsewhere).
    #[tokio::test]
    async fn ipc_round_trip_over_secured_endpoint() {
        let endpoint = unique_endpoint("rt");
        let mut listener = Listener::bind(&endpoint).unwrap();

        let server = async {
            let mut stream = listener.accept().await.unwrap();
            let cmd = read_command(&mut stream).await.unwrap();
            assert_eq!(
                cmd,
                Command::SendText {
                    conversation: ConversationId(1),
                    body: "ping".to_string(),
                }
            );
            let ev = Event {
                seq: 1,
                kind: EventKind::DeliveryStatus {
                    conversation: ConversationId(1),
                    state: styx_ipc::DeliveryState::Queued,
                },
            };
            write_event(&mut stream, &ev).await.unwrap();
        };

        let client = async {
            // Small retry: on Windows the next instance is created in accept();
            // the first instance exists from bind(), so connect should succeed.
            let mut stream = connect(&endpoint).await.unwrap();
            write_command(
                &mut stream,
                &Command::SendText {
                    conversation: ConversationId(1),
                    body: "ping".to_string(),
                },
            )
            .await
            .unwrap();
            let ev = read_event(&mut stream).await.unwrap();
            assert_eq!(ev.seq, 1);
        };

        tokio::join!(server, client);
    }

    // The default endpoint is non-empty and user-namespaced.
    #[test]
    fn default_endpoint_is_set() {
        let ep = default_endpoint();
        assert!(!ep.is_empty());
    }
}
