//! MySQL 8 upstream only. Require a verified TLS connection even for cache hits.
use super::*;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

const PLUGIN_NAME: &[u8] = b"caching_sha2_password\0";

fn greeting_fields(packet: &[u8]) -> io::Result<(u32, &[u8], &[u8])> {
    let banner = packet.strip_prefix(&[10]).ok_or_else(invalid)?;
    let end = banner.iter().position(|b| *b == 0).ok_or_else(invalid)?;
    let fields = banner.get(end + 1..).ok_or_else(invalid)?;
    if fields.len() != 44 + PLUGIN_NAME.len()
        || &fields[44..] != PLUGIN_NAME
        || fields[12] != 0
        || fields[20] != 21
        || fields[43] != 0
    {
        return Err(invalid());
    }
    let caps = u32::from_le_bytes([fields[13], fields[14], fields[18], fields[19]]);
    let required = V41 | DATABASE | SSL | PLUGIN | SECURE;
    if caps & required != required {
        return Err(invalid());
    }
    Ok((caps & FLAGS & !ATTRS | SSL, &fields[4..12], &fields[31..43]))
}

pub(super) async fn connect(
    a: &Access,
    charset: u8,
    mut tcp: TcpStream,
    greeting: &[u8],
) -> io::Result<Box<dyn Io>> {
    let (caps, first, last) = greeting_fields(greeting)?;
    let UpstreamAuth::Password(pass) = &a.auth else {
        return Err(invalid());
    };
    let pass = pass.current().map_err(|_| invalid())?;
    let password = pass.expose_secret();
    if !a.target.secure() || password.is_empty() || password.contains('\0') {
        return Err(invalid());
    }
    send(&mut tcp, 1, &preamble(caps, charset)).await?;
    let mut tls = a.target.upgrade(tcp, None).await.map_err(|_| invalid())?;
    // MySQL caching_sha2_password fast authentication, on the upstream leg only.
    let stage1 = Sha256::digest(password.as_bytes());
    let mut token = Sha256::new()
        .chain_update(Sha256::digest(stage1))
        .chain_update(first)
        .chain_update(last)
        .finalize();
    for (out, original) in token.iter_mut().zip(stage1) {
        *out ^= original;
    }
    let mut login = preamble(caps & !ATTRS, charset);
    login.extend(a.role.as_str().as_bytes());
    login.extend([0, 32]);
    login.extend(token);
    login.extend(a.target.dbname.as_bytes());
    login.push(0);
    login.extend(PLUGIN_NAME);
    send(&mut tls, 2, &login).await?;
    let reply = read(&mut tls, 3).await?;
    let next = match reply.as_slice() {
        [1, 3] => 4,
        [1, 4] => {
            // A cold cache requests the terminated password over authenticated TLS.
            let value = SecretString::from(format!("{password}\0"));
            send(&mut tls, 4, value.expose_secret().as_bytes()).await?;
            5
        }
        _ => return Err(invalid()),
    };
    if read(&mut tls, next).await?.first() != Some(&0) {
        return Err(invalid());
    }
    Ok(tls)
}
