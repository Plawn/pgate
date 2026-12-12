//! The PROXY protocol header a load balancer puts in front of a connection
//! (HAProxy's, versions 1 and 2): who the client really is.
//!
//! Behind a TCP load balancer every connection comes from the balancer; the
//! audit would name it instead of the user's machine. With
//! `pgate.listener.proxy_protocol` the header is **required** on every
//! connection and its source address replaces the peer's. It is believed
//! without proof: the port must then be reachable from the balancer only.
//!
//! Nothing past the header is read: the PostgreSQL bytes that follow are the
//! handshake's.

use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The longest version 1 line, `\r\n` included.
const V1_MAX: usize = 107;
/// Addresses and TLVs of a version 2 header: far more than a balancer sends.
const V2_MAX: usize = 2048;

fn invalid(what: &str) -> Error {
    Error::new(ErrorKind::InvalidData, format!("PROXY protocol: {what}"))
}

/// Reads the header. `None`: the balancer speaks for itself (a health check,
/// `LOCAL` or `UNKNOWN`), the peer address stands.
pub async fn read_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<SocketAddr>> {
    // Both versions are longer than this, so nothing of what follows is taken.
    let mut start = [0u8; 12];
    stream.read_exact(&mut start).await?;
    if start == V2_SIGNATURE {
        return read_v2(stream).await;
    }
    if !start.starts_with(b"PROXY ") {
        return Err(invalid("no header (is the balancer sending it?)"));
    }
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= V1_MAX {
            return Err(invalid("version 1 line too long"));
        }
        line.push(stream.read_u8().await?);
    }
    parse_v1(&line[..line.len() - 2])
}

fn parse_v1(line: &[u8]) -> Result<Option<SocketAddr>> {
    let line = std::str::from_utf8(line).map_err(|_| invalid("version 1 line is not ASCII"))?;
    let mut fields = line.split(' ');
    let (_proxy, family) = (fields.next(), fields.next());
    match family {
        Some("UNKNOWN") => return Ok(None),
        Some("TCP4" | "TCP6") => {}
        _ => return Err(invalid("unknown version 1 family")),
    }
    let (Some(source), Some(_destination), Some(port), Some(_), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(invalid("malformed version 1 line"));
    };
    let ip: IpAddr = source
        .parse()
        .map_err(|_| invalid("malformed source address"))?;
    if ip.is_ipv4() != (family == Some("TCP4")) {
        return Err(invalid("source address of the wrong family"));
    }
    let port: u16 = port.parse().map_err(|_| invalid("malformed source port"))?;
    Ok(Some(SocketAddr::new(ip, port)))
}

async fn read_v2<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<SocketAddr>> {
    let mut fixed = [0u8; 4];
    stream.read_exact(&mut fixed).await?;
    let [version_command, family, length @ ..] = fixed;
    let length = usize::from(u16::from_be_bytes(length));
    if version_command >> 4 != 2 {
        return Err(invalid("unknown version"));
    }
    if length > V2_MAX {
        return Err(invalid("version 2 header too long"));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    match version_command & 0x0f {
        // LOCAL: the balancer's own connection.
        0 => return Ok(None),
        1 => {}
        _ => return Err(invalid("unknown version 2 command")),
    }
    // Source address, destination address, source port, destination port;
    // TLVs after them are skipped.
    match family >> 4 {
        1 if body.len() >= 12 => {
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[8], body[9]]);
            Ok(Some(SocketAddr::new(ip.into(), port)))
        }
        2 if body.len() >= 36 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&body[..16]);
            let port = u16::from_be_bytes([body[32], body[33]]);
            Ok(Some(SocketAddr::new(Ipv6Addr::from(ip).into(), port)))
        }
        1 | 2 => Err(invalid("version 2 addresses cut short")),
        // AF_UNSPEC, or a UNIX socket: no address to report.
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header, then the first bytes of PostgreSQL: they must be left.
    async fn read(header: &[u8]) -> (Result<Option<SocketAddr>>, Vec<u8>) {
        let mut bytes = header.to_vec();
        bytes.extend(b"REST");
        let mut stream = bytes.as_slice();
        let result = read_header(&mut stream).await;
        (result, stream.to_vec())
    }

    fn v2(version_command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut header = V2_SIGNATURE.to_vec();
        header.extend([version_command, family]);
        header.extend((body.len() as u16).to_be_bytes());
        header.extend(body);
        header
    }

    #[tokio::test]
    async fn version_1_names_the_client() {
        let (source, rest) = read(b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 6432\r\n").await;
        assert_eq!(source.unwrap(), Some("203.0.113.7:51234".parse().unwrap()));
        assert_eq!(rest, b"REST");

        let (source, rest) = read(b"PROXY TCP6 2001:db8::7 ::1 51234 6432\r\n").await;
        assert_eq!(
            source.unwrap(),
            Some("[2001:db8::7]:51234".parse().unwrap())
        );
        assert_eq!(rest, b"REST");

        let (source, rest) = read(b"PROXY UNKNOWN\r\n").await;
        assert_eq!(source.unwrap(), None);
        assert_eq!(rest, b"REST");
    }

    #[tokio::test]
    async fn version_2_names_the_client() {
        let mut body = vec![203, 0, 113, 7, 10, 0, 0, 1];
        body.extend(51234u16.to_be_bytes());
        body.extend(6432u16.to_be_bytes());
        // A TLV the balancer added: skipped.
        body.extend([0x04, 0x00, 0x01, 0xaa]);
        let (source, rest) = read(&v2(0x21, 0x11, &body)).await;
        assert_eq!(source.unwrap(), Some("203.0.113.7:51234".parse().unwrap()));
        assert_eq!(rest, b"REST");

        let mut body = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        body.extend(Ipv6Addr::LOCALHOST.octets());
        body.extend(51234u16.to_be_bytes());
        body.extend(6432u16.to_be_bytes());
        let (source, _) = read(&v2(0x21, 0x21, &body)).await;
        assert_eq!(
            source.unwrap(),
            Some("[2001:db8::7]:51234".parse().unwrap())
        );

        // The health check of the balancer.
        let (source, rest) = read(&v2(0x20, 0x00, &[])).await;
        assert_eq!(source.unwrap(), None);
        assert_eq!(rest, b"REST");
    }

    #[tokio::test]
    async fn anything_else_is_refused() {
        let ssl_request = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f, 0, 0, 0, 0];
        let long = format!("PROXY TCP4 {} 10.0.0.1 1 2\r\n", "1".repeat(120));
        let cases: [&[u8]; 8] = [
            &ssl_request,
            b"PROXY TCP4 203.0.113.7 10.0.0.1 51234\r\n",
            b"PROXY TCP4 2001:db8::7 ::1 51234 6432\r\n",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 99999 6432\r\n",
            b"PROXY UDP4 203.0.113.7 10.0.0.1 51234 6432\r\n",
            long.as_bytes(),
            &v2(0x11, 0x11, &[0; 12]),
            &v2(0x21, 0x11, &[0; 4]),
        ];
        for case in cases {
            let (source, _) = read(case).await;
            assert!(source.is_err(), "{:?}", String::from_utf8_lossy(case));
        }
        // Cut before its end.
        let mut cut: &[u8] = b"PROXY TCP4 203.0";
        assert!(read_header(&mut cut).await.is_err());
    }
}
