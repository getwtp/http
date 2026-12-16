use std::io;
use std::sync::{Arc, Once};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::socket::Sock;

static PROVIDER: Once = Once::new();

// `ring` rather than `aws-lc-rs`: it builds everywhere without cmake, and it is
// a placeholder anyway. Post-quantum key exchange belongs in the fingerprint
// work (doc 001), where we decide what the ClientHello should look like rather
// than inheriting whatever the default provider ships.
#[allow(deprecated)]
fn config() -> Arc<ClientConfig> {
    PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub type Stream = StreamOwned<ClientConnection, Sock>;

/// The name a handshake is made for: a DNS name, or an IP literal without the
/// brackets URL syntax puts around it.
fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad server name: {host}"),
        )
    })
}

/// Wraps `sock` in TLS for `host` and completes the handshake, giving up after
/// `handshake` of silence rather than waiting on a peer that stopped talking.
pub fn connect(mut sock: Sock, host: &str, handshake: Duration) -> io::Result<Stream> {
    let name = server_name(host)?;
    let conn = ClientConnection::new(config(), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    sock.set_stall(handshake);
    let mut stream = StreamOwned::new(conn, sock);
    {
        let StreamOwned { conn, sock } = &mut stream;
        conn.complete_io(sock)?;
    }
    // The handshake has its own limit; a transfer has the read one.
    stream.sock.reset_stall();
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_host_is_a_server_name_but_its_brackets_are_not() {
        // The URL parser hands over the address itself, so a bracketed literal
        // is a bug somewhere else; keeping both cases pinned says which.
        assert!(matches!(
            server_name("::1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name("example.com").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(server_name("[::1]").is_err());
    }
}
