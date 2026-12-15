use bytes::BytesMut;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::UnixStream;

/// The client code (defined in pttbbs include/daemons.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientCode(pub u32);

impl ClientCode {
    /// The client code of an SSH connection, from the SSH identification string in
    /// `sshid`.
    pub fn ssh(sshid: &[u8]) -> Self {
        Self::program_name(sshid).map_or(Self(0), |name| Self(crc32(name)))
    }

    /// The client code of a WebSocket connection, from the `User-Agent` value in
    /// `user_agent`.
    pub fn websocket(user_agent: &str) -> Self {
        Self::agent_program(user_agent).map_or(Self(0), |name| Self(crc32(name)))
    }

    /// The program name of an SSH identification string ("SSH-2.0-" then the
    /// software version, up to the first "_", "-" or space, at most 32 bytes),
    /// e.g. "PuTTY" of "SSH-2.0-PuTTY_Release_0.70", "BePTT" of
    /// "SSH-2.0-BePTT_Android_7.2.9.1070209002". None if there is none.
    pub fn program_name(sshid: &[u8]) -> Option<&[u8]> {
        let rest = sshid.strip_prefix(b"SSH-")?;
        let rest = &rest[rest.iter().position(|&c| c == b'-')? + 1..];
        let end = rest
            .iter()
            .position(|&c| matches!(c, b'_' | b'-' | b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(rest.len());
        let name = &rest[..end.min(32)];
        (!name.is_empty()).then_some(name)
    }

    /// The program name of a `User-Agent` value, which is what `wsproxy` names
    /// a web client by: what comes before the first `/` (which separates a name
    /// from its version), white-space, or `(` (which starts a platform note),
    /// e.g. "Mozilla" of "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", at most
    /// 32 bytes. A value that is only a name is taken whole. None if there is
    /// no name.
    pub fn agent_program(user_agent: &str) -> Option<&[u8]> {
        let ua = user_agent.trim_start();
        let end = ua
            .find(|c: char| c == '/' || c.is_whitespace() || c == '(')
            .unwrap_or(ua.len());
        let bytes = &ua.as_bytes()[..end];
        let name = &bytes[..bytes.len().min(32)];
        (!name.is_empty()).then_some(name)
    }
}

pub struct ConnData {
    pub addr: SocketAddr,
    pub encoding: u32,
    pub lport: u16,
    pub flags: u32,
    pub client_code: ClientCode,
    /// The program name `client_code` is taken from; logind keeps it even
    /// when telnet negotiation replaces the code. Cut to `UA_NAME_LEN - 1`.
    pub ua_name: Vec<u8>,
}

impl ConnData {
    pub const CONV_NORMAL: u32 = 0;
    pub const CONV_UTF8: u32 = 1;

    pub const CONN_FLAG_SECURE: u32 = 1;
    /// From wsproxy (CONN_FLAG_WEBSOCKET in pttbbs include/daemons.h): tells
    /// logind the login came in over a WebSocket, from bbs-wsd.
    pub const CONN_FLAG_WEBSOCKET: u32 = 1 << 1;
    /// From bbs-sshd (CONN_FLAG_SSH in pttbbs include/daemons.h): tells logind
    /// the login came in over SSH.
    pub const CONN_FLAG_SSH: u32 = 1 << 2;

    /// LOGIN_UA_NAME_LEN in pttbbs include/daemons.h, with the NUL.
    pub const UA_NAME_LEN: usize = 16;

    pub fn serialize(&self) -> Option<Vec<u8>> {
        use bytes::BufMut;
        let mut conn_data = BytesMut::with_capacity(56);
        // u32: cb
        // u32: encoding
        // u32: ip_len
        // s16: ip
        // u16: rport
        // u16: lport
        // u32: flags
        // u32: client_code (logind before it takes only the 36 bytes above)
        // [u8; 16]: ua_name, NUL padded (logind before it takes 36 or 40)

        let cb = conn_data.capacity() as u32;
        conn_data.put_u32_le(cb);
        conn_data.put_u32_le(self.encoding);
        match self.addr {
            SocketAddr::V4(v4) => {
                let ip = v4.ip().octets();
                conn_data.put_u32_le(ip.len() as u32);
                conn_data.put_slice(&ip);
                conn_data.put_slice(&[0; 12]);
            }
            SocketAddr::V6(v6) => {
                let ip = v6.ip().octets();
                conn_data.put_u32_le(ip.len() as u32);
                conn_data.put_slice(&ip);
            }
        };
        conn_data.put_u16_le(self.addr.port());
        conn_data.put_u16_le(self.lport);
        conn_data.put_u32_le(self.flags);
        conn_data.put_u32_le(self.client_code.0);
        let mut name = [0u8; Self::UA_NAME_LEN];
        let n = self.ua_name.len().min(Self::UA_NAME_LEN - 1);
        name[..n].copy_from_slice(&self.ua_name[..n]);
        conn_data.put_slice(&name);
        assert_eq!(56, conn_data.len());
        Some(conn_data.to_vec())
    }
}

/// Write `data` to a `logind` connection socket, coping with partial writes.
async fn send_to_conn(conn: &UnixStream, data: &[u8]) -> io::Result<()> {
    let mut sent = 0;
    while sent < data.len() {
        conn.writable().await?;
        match conn.try_write(&data[sent..]) {
            Ok(n) => sent += n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

/// Open one session towards `logind`. connect its `connfwd` socket at
///
/// `logind_path` is the path to the unix socket of `logind` in `connfwd` mode.
/// The connection data in `conn_data` is sent during this call.
pub async fn connect(logind_path: &Path, conn_data: &ConnData) -> io::Result<UnixStream> {
    let conn = UnixStream::connect(logind_path).await?;
    send_to_conn(&conn, &conn_data.serialize().expect("conn data serializes")).await?;
    Ok(conn)
}

pub fn encoding_name(encoding: u32) -> &'static str {
    match encoding {
        ConnData::CONV_NORMAL => "big5",
        ConnData::CONV_UTF8 => "utf8",
        _ => "unknown",
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bbs-common-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("cannot create the temp dir");
        dir
    }

    #[tokio::test]
    async fn opens_a_conn_and_reports_the_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = temp_dir("conn");
        let path = dir.join("logind.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("cannot bind");

        let conn_data = ConnData {
            addr: "127.0.0.1:2022".parse().expect("an address"),
            encoding: ConnData::CONV_UTF8,
            lport: 2023,
            flags: ConnData::CONN_FLAG_SECURE | ConnData::CONN_FLAG_SSH,
            client_code: ClientCode(0x1122_3344),
            ua_name: b"SwiftNIOSSH_and_more".to_vec(),
        };
        let conn = connect(&path, &conn_data).await.expect("cannot connect");
        let (mut read_half, mut write_half) = conn.into_split();

        // What `logind` is handed to open the session with: the `connfwd`
        // header naming the client, then the byte stream both halves carry.
        let (logind, _peer) = listener.accept().await.expect("no connection");
        let (mut logind_reader, mut logind_writer) = logind.into_split();
        let mut header = [0u8; 56];
        logind_reader
            .read_exact(&mut header)
            .await
            .expect("no header");
        assert_eq!(&header[..4], &56u32.to_le_bytes());
        assert_eq!(&header[4..8], &ConnData::CONV_UTF8.to_le_bytes());
        assert_eq!(&header[8..12], &4u32.to_le_bytes());
        assert_eq!(&header[12..16], &[127, 0, 0, 1]);
        assert_eq!(&header[16..28], &[0; 12]);
        assert_eq!(&header[28..30], &2022u16.to_le_bytes());
        assert_eq!(&header[30..32], &2023u16.to_le_bytes());
        assert_eq!(
            &header[32..36],
            &(ConnData::CONN_FLAG_SECURE | ConnData::CONN_FLAG_SSH).to_le_bytes()
        );
        assert_eq!(&header[36..40], &0x1122_3344u32.to_le_bytes());
        // Cut to 15 bytes and a NUL.
        assert_eq!(&header[40..56], b"SwiftNIOSSH_and\0");

        write_half
            .write_all(b"to logind")
            .await
            .expect("cannot write to logind");
        let mut asked = [0u8; 9];
        logind_reader
            .read_exact(&mut asked)
            .await
            .expect("nothing reached logind");
        assert_eq!(&asked, b"to logind");

        logind_writer
            .write_all(b"from")
            .await
            .expect("cannot answer to the client");
        let mut from_logind = [0u8; 4];
        read_half
            .read_exact(&mut from_logind)
            .await
            .expect("nothing from logind");
        assert_eq!(&from_logind, b"from");

        std::fs::remove_dir_all(&dir).expect("cannot remove the temp dir");
    }

    #[test]
    fn program_names() {
        for (id, want) in [
            (&b"SSH-2.0-PuTTY_Release_0.70"[..], Some(&b"PuTTY"[..])),
            (b"SSH-2.0-SwiftNIOSSH_1.0", Some(b"SwiftNIOSSH")),
            (b"SSH-2.0-BePTT_Android_7.2.9.1070209002", Some(b"BePTT")),
            (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", Some(b"OpenSSH")),
            (b"SSH-2.0-JSCH-0.1.54", Some(b"JSCH")),
            (b"SSH-1.99-Go", Some(b"Go")),
            (b"SSH-2.0-", None),
            (b"SSH-2.0-_x", None),
            (b"garbage", None),
        ] {
            assert_eq!(
                ClientCode::program_name(id),
                want,
                "{:?}",
                String::from_utf8_lossy(id)
            );
        }
    }

    #[test]
    fn client_codes() {
        // zlib.crc32 (what wsproxy and the activity service compute).
        assert_eq!(
            ClientCode::ssh(b"SSH-2.0-PuTTY_Release_0.70"),
            ClientCode(0x0505_9f14)
        );
        assert_eq!(
            ClientCode::ssh(b"SSH-2.0-BePTT_Android_7.2.9"),
            ClientCode(0x3684_d808)
        );
        assert_eq!(
            ClientCode::ssh(b"SSH-2.0-OpenSSH_9.6"),
            ClientCode(0x294d_f8fe)
        );
        assert_eq!(ClientCode::ssh(b"nope"), ClientCode(0));
    }

    #[test]
    fn agent_programs() {
        for (agent, want) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                Some(&b"Mozilla"[..]),
            ),
            ("curl/8.5.0", Some(b"curl")),
            ("  Wget/1.21 ", Some(b"Wget")),
            ("python-urllib3/2.2.2", Some(b"python-urllib3")),
            ("Mozilla", Some(b"Mozilla")),
            // A name can stand alone, and ends at white-space or a `(` note.
            ("node v21.7.3", Some(b"node")),
            (
                "Safari (Macintosh; Intel Mac OS X 10_15_7)",
                Some(b"Safari"),
            ),
            ("curl 8.5.0", Some(b"curl")),
            ("Wget 1.21\r", Some(b"Wget")),
            ("\tWget/1.21", Some(b"Wget")),
            ("", None),
            ("  /5.0", None),
            ("(internal tool) 1.0", None),
        ] {
            assert_eq!(ClientCode::agent_program(agent), want, "{agent:?}");
        }
        // A name longer than what a client code is taken from is cut down.
        assert_eq!(
            ClientCode::agent_program(&"x".repeat(40)).map(|n| n.len()),
            Some(32)
        );
    }

    #[test]
    fn websocket_codes() {
        // zlib.crc32 (what wsproxy and the activity service compute).
        assert_eq!(
            ClientCode::websocket("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            ClientCode(0x066e_718e)
        );
        assert_eq!(ClientCode::websocket("curl/8.5.0"), ClientCode(0x03e0_1b4d));
        assert_eq!(
            ClientCode::websocket("python-urllib3/2.2.2"),
            ClientCode(0x6745_1a79)
        );
        assert_eq!(
            ClientCode::websocket("node v21.7.3"),
            ClientCode(0x857f_e845)
        );
        assert_eq!(
            ClientCode::websocket("Safari (Macintosh; Intel Mac OS X)"),
            ClientCode(0xe1b5_4e47)
        );
        assert_eq!(ClientCode::websocket("/5.0"), ClientCode(0));
        assert_eq!(ClientCode::websocket("(internal tool) 1.0"), ClientCode(0));
    }
}
