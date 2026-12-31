//! Minimal SOCKS5 (RFC 1928) client support for Tor `.onion` peers.
//!
//! ORVEX only needs the NO AUTH (0x00) method and the DOMAINNAME (0x03)
//! CONNECT command. Using DOMAINNAME for `.onion` hostnames means the Tor
//! proxy resolves the address remotely, so no local DNS lookup is performed
//! and no DNS leak occurs.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_METHOD_NO_AUTH: u8 = 0x00;
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Local Tor SOCKS5 endpoints probed when dialing `.onion` peers without an
/// explicit `--socks5` proxy. Tor daemon defaults to 9050 and Tor Browser to
/// 9150.
pub const LOCAL_TOR_SOCKS5_ADDRESSES: [&str; 2] = ["127.0.0.1:9050", "127.0.0.1:9150"];

const LOCAL_TOR_PROBE_TIMEOUT: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Error {
    InvalidHost(String),
    Io(String),
    Protocol(String),
    ConnectRejected { reply: u8, message: String },
}

impl fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost(message) => write!(f, "invalid SOCKS5 target host: {message}"),
            Self::Io(message) => write!(f, "SOCKS5 I/O error: {message}"),
            Self::Protocol(message) => write!(f, "SOCKS5 protocol error: {message}"),
            Self::ConnectRejected { reply, message } => {
                write!(f, "SOCKS5 CONNECT rejected (reply 0x{reply:02x}): {message}")
            }
        }
    }
}

impl std::error::Error for Socks5Error {}

impl From<io::Error> for Socks5Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// Client greeting offered to the SOCKS5 server: version 5, one method,
/// NO AUTH (0x00).
pub const fn no_auth_greeting() -> [u8; 3] {
    [SOCKS5_VERSION, 0x01, SOCKS5_METHOD_NO_AUTH]
}

/// Builds an RFC 1928 CONNECT request using the DOMAINNAME address type
/// (0x03) so the proxy performs remote name resolution.
///
/// Wire format:
/// `VER(5) | CMD(1) | RSV(0) | ATYP(3) | LEN | DST.ADDR | DST.PORT(BE)`.
pub fn domain_connect_request(host: &str, port: u16) -> Result<Vec<u8>, Socks5Error> {
    let host = host.trim();
    if host.is_empty() {
        return Err(Socks5Error::InvalidHost("host is empty".to_owned()));
    }
    if host.len() > usize::from(u8::MAX) {
        return Err(Socks5Error::InvalidHost(format!(
            "host is too long ({} bytes, maximum 255)",
            host.len()
        )));
    }
    if host.bytes().any(|byte| byte.is_ascii_whitespace() || byte == 0) {
        return Err(Socks5Error::InvalidHost(
            "host contains whitespace or a NUL byte".to_owned(),
        ));
    }
    if port == 0 {
        return Err(Socks5Error::InvalidHost("port must not be zero".to_owned()));
    }

    let mut request = Vec::with_capacity(7 + host.len());
    request.push(SOCKS5_VERSION);
    request.push(SOCKS5_CMD_CONNECT);
    request.push(0x00);
    request.push(SOCKS5_ATYP_DOMAIN);
    request.push(host.len() as u8);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

/// Description for RFC 1928 reply codes.
pub fn reply_code_description(reply: u8) -> &'static str {
    match reply {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown reply code",
    }
}

fn read_exact(stream: &mut TcpStream, buffer: &mut [u8]) -> Result<(), Socks5Error> {
    stream
        .read_exact(buffer)
        .map_err(|error| Socks5Error::Io(error.to_string()))
}

/// Performs the complete SOCKS5 handshake on an already-connected stream to
/// the proxy and requests `host:port` via DOMAINNAME CONNECT.
pub fn socks5_connect_domain(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
) -> Result<(), Socks5Error> {
    let request = domain_connect_request(host, port)?;

    stream.write_all(&no_auth_greeting())?;
    stream.flush()?;

    let mut method_reply = [0u8; 2];
    read_exact(stream, &mut method_reply)?;
    if method_reply[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unexpected method reply version 0x{:02x}",
            method_reply[0]
        )));
    }
    if method_reply[1] != SOCKS5_METHOD_NO_AUTH {
        return Err(Socks5Error::Protocol(format!(
            "proxy requires authentication method 0x{:02x}",
            method_reply[1]
        )));
    }

    stream.write_all(&request)?;
    stream.flush()?;

    let mut header = [0u8; 4];
    read_exact(stream, &mut header)?;
    if header[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unexpected CONNECT reply version 0x{:02x}",
            header[0]
        )));
    }
    if header[1] != 0x00 {
        return Err(Socks5Error::ConnectRejected {
            reply: header[1],
            message: reply_code_description(header[1]).to_owned(),
        });
    }

    let bound_length = match header[3] {
        SOCKS5_ATYP_IPV4 => 4,
        SOCKS5_ATYP_IPV6 => 16,
        SOCKS5_ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            read_exact(stream, &mut length)?;
            usize::from(length[0])
        }
        other => {
            return Err(Socks5Error::Protocol(format!(
                "unsupported CONNECT reply address type 0x{other:02x}"
            )));
        }
    };

    // Consume BND.ADDR and BND.PORT.
    let mut discard = vec![0u8; bound_length + 2];
    read_exact(stream, &mut discard)?;
    Ok(())
}

/// Connects to `proxy` and opens a SOCKS5 tunnel to `host:port` using
/// DOMAINNAME CONNECT.
pub fn connect_via_socks5(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, Socks5Error> {
    let mut stream = TcpStream::connect_timeout(&proxy, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;

    let result = socks5_connect_domain(&mut stream, host, port);

    match result {
        Ok(()) => {
            stream.set_read_timeout(None)?;
            stream.set_write_timeout(None)?;
            Ok(stream)
        }
        Err(error) => Err(error),
    }
}

/// Parses a `--socks5` / wallet proxy value (`host:port` or `IP:port`).
pub fn parse_socks5_proxy_address(value: &str) -> Result<SocketAddr, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("SOCKS5 proxy address is empty".to_owned());
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    let mut resolved = value
        .to_socket_addrs()
        .map_err(|error| format!("failed to resolve SOCKS5 proxy {value}: {error}"))?;
    resolved
        .next()
        .ok_or_else(|| format!("SOCKS5 proxy {value} resolved to no addresses"))
}

/// Probes the standard local Tor SOCKS5 ports (Tor daemon 9050, Tor Browser
/// 9150) and returns the first one that accepts a TCP connection.
pub fn detect_local_tor_socks5() -> Option<SocketAddr> {
    for address in LOCAL_TOR_SOCKS5_ADDRESSES {
        let address: SocketAddr = address.parse().expect("static Tor proxy address");
        if TcpStream::connect_timeout(&address, LOCAL_TOR_PROBE_TIMEOUT).is_ok() {
            return Some(address);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const ONION: &str = "beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion";

    #[test]
    fn no_auth_greeting_is_rfc1928() {
        assert_eq!(no_auth_greeting(), [0x05, 0x01, 0x00]);
    }

    #[test]
    fn domain_connect_request_encodes_onion_host_and_port() {
        let request = domain_connect_request(ONION, 9333).unwrap();
        assert_eq!(&request[..4], &[0x05, 0x01, 0x00, 0x03]);
        assert_eq!(usize::from(request[4]), ONION.len());
        assert_eq!(&request[5..5 + ONION.len()], ONION.as_bytes());
        assert_eq!(&request[5 + ONION.len()..], &[0x24, 0x75]); // 9333 = 0x2475
        assert_eq!(request.len(), 7 + ONION.len());
    }

    #[test]
    fn domain_connect_request_rejects_invalid_hosts() {
        assert!(domain_connect_request("", 9333).is_err());
        assert!(domain_connect_request("bad host.onion", 9333).is_err());
        assert!(domain_connect_request(ONION, 0).is_err());
        assert!(domain_connect_request(&"a".repeat(256), 9333).is_err());
    }

    #[test]
    fn socks5_handshake_sends_domain_connect_and_parses_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();

            let mut header = [0u8; 5];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header, [0x05, 0x01, 0x00, 0x03, ONION.len() as u8]);
            let mut host = vec![0u8; ONION.len()];
            stream.read_exact(&mut host).unwrap();
            assert_eq!(host, ONION.as_bytes());
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).unwrap();
            assert_eq!(u16::from_be_bytes(port), 9333);

            // Success reply with an IPv4 bound address.
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x24, 0x75])
                .unwrap();
        });

        let stream = connect_via_socks5(proxy, ONION, 9333, Duration::from_secs(2)).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), proxy);
        server.join().unwrap();
    }

    #[test]
    fn socks5_handshake_reports_connect_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            stream.write_all(&[0x05, 0x00]).unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).unwrap();
            let mut remainder = vec![0u8; usize::from(header[4]) + 2];
            stream.read_exact(&mut remainder).unwrap();
            stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
        });

        let error = connect_via_socks5(proxy, "example.onion", 9333, Duration::from_secs(2))
            .expect_err("proxy should reject CONNECT");
        assert!(matches!(error, Socks5Error::ConnectRejected { reply: 0x04, .. }));
        server.join().unwrap();
    }

    #[test]
    fn parses_socks5_proxy_addresses() {
        assert_eq!(
            parse_socks5_proxy_address("127.0.0.1:9150").unwrap(),
            "127.0.0.1:9150".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_socks5_proxy_address("  ").is_err());
    }
}
