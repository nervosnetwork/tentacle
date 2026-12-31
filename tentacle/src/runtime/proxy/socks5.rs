use std::{
    io::{self, ErrorKind},
    net::IpAddr,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use url::Host;

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_PASSWORD: u8 = 0x02;
const SOCKS5_USERPASS_VERSION: u8 = 0x01;

const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

const SOCKS5_REPLY_SUCCEEDED: u8 = 0x00;

fn describe_reply_code(code: u8) -> String {
    match code {
        0x01 => "general SOCKS server failure (0x01)".to_owned(),
        0x02 => "connection not allowed by ruleset (0x02)".to_owned(),
        0x03 => "network unreachable (0x03)".to_owned(),
        0x04 => "host unreachable (0x04)".to_owned(),
        0x05 => "connection refused (0x05)".to_owned(),
        0x06 => "TTL expired (0x06)".to_owned(),
        0x07 => "command not supported (0x07)".to_owned(),
        0x08 => "address type not supported (0x08)".to_owned(),
        // Tor ExtendedErrors (https://spec.torproject.org/socks-extensions.html)
        0xF0 => "onion service descriptor can not be found (0xF0)".to_owned(),
        0xF1 => "onion service descriptor is invalid (0xF1)".to_owned(),
        0xF2 => "onion service introduction failed (0xF2)".to_owned(),
        0xF3 => "onion service rendezvous failed (0xF3)".to_owned(),
        0xF4 => "onion service missing client authorization (0xF4)".to_owned(),
        0xF5 => "onion service wrong client authorization (0xF5)".to_owned(),
        0xF6 => "onion service invalid address (0xF6)".to_owned(),
        0xF7 => "onion service intro timed out (0xF7)".to_owned(),
        other => format!("unsupported SOCKS5 reply code 0x{other:02x}"),
    }
}

async fn socks5_handshake<S>(
    stream: &mut S,
    credentials: Option<(&str, &str)>,
    target_addr: &str,
    target_port: u16,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some((username, password)) = credentials {
        if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "SOCKS5 username or password exceeds 255 bytes",
            ));
        }
        stream
            .write_all(&[SOCKS5_VERSION, 2, SOCKS5_AUTH_NONE, SOCKS5_AUTH_PASSWORD])
            .await?;
    } else {
        stream
            .write_all(&[SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE])
            .await?;
    }
    stream.flush().await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unsupported SOCKS version 0x{:02x}", method_reply[0]),
        ));
    }

    match (method_reply[1], credentials) {
        (SOCKS5_AUTH_NONE, _) => {}
        (SOCKS5_AUTH_PASSWORD, Some((username, password))) => {
            let user_bytes = username.as_bytes();
            let pass_bytes = password.as_bytes();
            let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_req.push(SOCKS5_USERPASS_VERSION);
            auth_req.push(user_bytes.len() as u8);
            auth_req.extend_from_slice(user_bytes);
            auth_req.push(pass_bytes.len() as u8);
            auth_req.extend_from_slice(pass_bytes);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[0] != SOCKS5_USERPASS_VERSION {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "unsupported SOCKS5 username/password auth version 0x{:02x}",
                        auth_reply[0]
                    ),
                ));
            }
            if auth_reply[1] != SOCKS5_REPLY_SUCCEEDED {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "SOCKS5 username/password authentication rejected (status 0x{:02x})",
                        auth_reply[1]
                    ),
                ));
            }
        }
        (method, _) => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("SOCKS5 proxy selected unacceptable auth method 0x{method:02x}"),
            ));
        }
    }

    let mut req = Vec::with_capacity(7 + target_addr.len());
    req.extend_from_slice(&[SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00]);
    match target_addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(SOCKS5_ATYP_IPV4);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(SOCKS5_ATYP_IPV6);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let domain = target_addr.as_bytes();
            if domain.is_empty() || domain.len() > u8::MAX as usize {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid SOCKS5 target domain length {}", domain.len()),
                ));
            }
            req.push(SOCKS5_ATYP_DOMAIN);
            req.push(domain.len() as u8);
            req.extend_from_slice(domain);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unsupported SOCKS version 0x{:02x}", reply_hdr[0]),
        ));
    }
    if reply_hdr[1] != SOCKS5_REPLY_SUCCEEDED {
        return Err(io::Error::other(format!(
            "SOCKS5 connect failed: {}",
            describe_reply_code(reply_hdr[1])
        )));
    }

    match reply_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        atyp => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported SOCKS5 bind address type 0x{atyp:02x}"),
            ));
        }
    }

    Ok(())
}

pub async fn connect(
    socks_server: url::Url,
    target_addr: String,
    target_port: u16,
) -> io::Result<TcpStream> {
    let port = socks_server
        .port()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "socks_server should have port"))?;
    let mut stream = match socks_server.host() {
        Some(Host::Ipv4(ip)) => TcpStream::connect((ip, port)).await?,
        Some(Host::Ipv6(ip)) => TcpStream::connect((ip, port)).await?,
        Some(Host::Domain(domain)) => TcpStream::connect((domain, port)).await?,
        None => {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "socks_server should have host",
            ));
        }
    };

    let credentials = if socks_server.username().is_empty() {
        None
    } else {
        Some((
            socks_server.username(),
            socks_server.password().unwrap_or_default(),
        ))
    };

    socks5_handshake(&mut stream, credentials, &target_addr, target_port).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::{connect, describe_reply_code, socks5_handshake};
    use std::io::ErrorKind;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        net::TcpListener,
    };

    #[test]
    fn describe_reply_code_never_panics_for_any_byte() {
        for code in 0u8..=u8::MAX {
            let msg = describe_reply_code(code);
            assert!(!msg.is_empty());
        }
    }

    #[tokio::test]
    async fn socks5_handles_tor_extended_error_reply_codes_without_panicking() {
        for code in [0x09u8, 0xF0, 0xF1, 0xF7, 0xFF] {
            let (mut client, mut server) = duplex(256);
            let server_task = tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                server.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req_hdr = [0u8; 5];
                server.read_exact(&mut req_hdr).await.unwrap();
                let mut rest = vec![0u8; req_hdr[4] as usize + 2];
                server.read_exact(&mut rest).await.unwrap();

                server
                    .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            });

            let err = socks5_handshake(&mut client, None, "example.onion", 8115)
                .await
                .expect_err("non-zero SOCKS5 reply code must return Err");
            assert_eq!(err.kind(), ErrorKind::Other);
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn socks5_without_credentials_offers_only_no_auth_and_rejects_password_method() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 2];
            sock.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            sock.read_exact(&mut methods).await.unwrap();
            // Must offer only NO_AUTH (0x00), never duplicate [0x00, 0x00]
            assert_eq!(hdr, [0x05, 0x01]);
            assert_eq!(methods, vec![0x00]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();
        });

        let url = url::Url::parse(&format!("socks5://{addr}")).unwrap();
        let err = connect(url, "127.0.0.1".to_owned(), 8115)
            .await
            .expect_err("proxy requesting 0x02 without credentials must return Err");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_password_auth_and_domain_connect_succeed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 4];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth = [0u8; 11];
            sock.read_exact(&mut auth).await.unwrap();
            assert_eq!(&auth, b"\x01\x04user\x04pass");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 5];
            sock.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut target = vec![0u8; req_hdr[4] as usize + 2];
            sock.read_exact(&mut target).await.unwrap();
            assert_eq!(&target[..target.len() - 2], b"example.onion");
            assert_eq!(&target[target.len() - 2..], &8115u16.to_be_bytes());

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0xb3])
                .await
                .unwrap();
            sock.write_all(b"ok").await.unwrap();
        });

        let url = url::Url::parse(&format!("socks5://user:pass@{addr}")).unwrap();
        let mut stream = connect(url, "example.onion".to_owned(), 8115)
            .await
            .expect("authenticated SOCKS5 connect should succeed");
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        server_task.await.unwrap();
    }
}
