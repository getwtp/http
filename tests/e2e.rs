//! End to end: this client, a real relay, a real HTTP server.
//!
//! The relay is the Node reference implementation, spawned as a child process,
//! because that is what the client will actually talk to.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use wayfarer_http::{fetch, fetch_with, fetch_with_options, Limits, Options, Timeouts, Url};

fn free_port() -> u16 {
    // `bind(0)` hands out a port and then lets it go, so the next `bind(0)` in a
    // sibling test can be given the same number before this test has taken it
    // back. Remembering what has been handed out keeps two tests apart; it does
    // not help against another process, which no test can.
    static TAKEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut taken = TAKEN.lock().unwrap();
        if !taken.contains(&port) {
            taken.push(port);
            return port;
        }
    }
}

/// Serves `responses` in order, one per connection, then exits the thread.
fn serve(port: u16, responses: Vec<String>) -> thread::JoinHandle<()> {
    let responses = responses.into_iter().map(String::into_bytes).collect();
    serve_bytes(port, responses)
}

/// `serve` for a response that is not UTF-8: a field value may carry obs-text,
/// so a test of one cannot be written as a `String`.
fn serve_bytes(port: u16, responses: Vec<Vec<u8>>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        for response in responses {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf);
            socket.write_all(&response).unwrap();
            socket.flush().unwrap();
        }
    })
}

fn stop(mut relay: Child) {
    let _ = relay.kill();
    let _ = relay.wait();
}

/// `serve`, keeping the request line of every connection it answers.
fn serve_capturing(
    port: u16,
    responses: Vec<String>,
) -> (thread::JoinHandle<()>, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::clone(&seen);
    let handle = thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        for response in responses {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let line = head.lines().next().unwrap_or_default().to_string();
            requests.lock().unwrap().push(line);
            socket.write_all(response.as_bytes()).unwrap();
            socket.flush().unwrap();
        }
    });
    (handle, seen)
}

fn relay_path() -> PathBuf {
    // Not canonicalized: on Windows that yields a \?\ path, which node refuses.
    // The reference relay is another repository now, so a checkout of this crate
    // alone has none: WTP_RELAY_DIR names it, and the fallback is the sibling
    // checkout that the CI job makes (../wayfarer/relay).
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = match std::env::var("WTP_RELAY_DIR") {
        Ok(dir) => vec![PathBuf::from(dir)],
        Err(_) => vec![
            manifest.join("../relay"),
            manifest.join("../wayfarer/relay"),
        ],
    };
    candidates
        .into_iter()
        .map(|dir| dir.join("src/relay.mjs"))
        .find(|path| path.exists())
        .unwrap_or_else(|| manifest.join("../wayfarer/relay/src/relay.mjs"))
}

fn start_relay(port: u16, allow_ports: &[u16]) -> Child {
    let ports = allow_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut child = Command::new("node")
        .arg(relay_path())
        .arg(port.to_string())
        .arg("--allow-private")
        .arg(format!("--ports={ports}"))
        .spawn()
        .expect("could not start the relay");

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return child;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("relay did not start listening on {port}");
}

#[test]
fn fetches_a_plain_http_body_through_the_relay() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &response.body[..]);

    stop(relay);
    server.join().unwrap();
}

#[test]
fn the_request_line_carries_no_fragment_and_always_a_path() {
    let web = free_port();
    let relay_port = free_port();
    let ok = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi".to_string();
    let (server, seen) = serve_capturing(web, vec![ok; 3]);
    let relay = start_relay(relay_port, &[web]);
    let addr = format!("127.0.0.1:{relay_port}");

    for url in [
        format!("http://127.0.0.1:{web}/a?b=1#c"),
        format!("http://127.0.0.1:{web}?q=1"),
        format!("http://127.0.0.1:{web}/#top"),
    ] {
        let url = Url::parse(&url).unwrap();
        fetch(&addr, &url).expect("fetch failed");
    }

    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            "GET /a?b=1 HTTP/1.1",
            "GET /?q=1 HTTP/1.1",
            "GET / HTTP/1.1"
        ],
        "a fragment reached the wire, or a query lost its path"
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_latin1_field_value_and_a_folded_field_arrive_whole() {
    let web = free_port();
    let relay_port = free_port();
    let mut response = b"HTTP/1.1 200 OK\r\nx-note: one\r\n  two\r\n\
         content-disposition: filename=\"caf"
        .to_vec();
    response.push(0xe9);
    response
        .extend_from_slice(b".txt\"\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world");
    let server = serve_bytes(web, vec![response]);
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &response.body[..]);
    assert_eq!(Some("one two"), response.header("x-note"));
    assert!(
        response
            .header("content-disposition")
            .unwrap()
            .contains("caf\u{fffd}.txt"),
        "{:?}",
        response.header("content-disposition")
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_gzip_body_comes_back_with_a_head_that_describes_it() {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(b"hello world").unwrap();
    let compressed = encoder.finish().unwrap();

    let web = free_port();
    let relay_port = free_port();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        compressed.len()
    )
    .into_bytes();
    response.extend_from_slice(&compressed);
    let server = serve_bytes(web, vec![response]);
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(b"hello world", &response.body[..]);
    assert_eq!(None, response.header("content-encoding"));
    assert_eq!(
        Some(response.body.len().to_string()),
        response.header("content-length").map(str::to_string),
        "the declared length must describe the bytes the caller holds"
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn an_interim_response_is_skipped_for_the_real_one() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 103 Early Hints\r\nlink: </style.css>; rel=preload\r\n\r\n\
             HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &response.body[..]);
    assert_eq!(None, response.header("link"));

    stop(relay);
    server.join().unwrap();
}

#[test]
fn follows_a_redirect() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nmoved".to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/old")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"moved", &response.body[..]);

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_protocol_relative_redirect_goes_to_the_host_it_names() {
    let first = free_port();
    let second = free_port();
    let relay_port = free_port();
    let redirecting = serve(
        first,
        vec![format!(
            "HTTP/1.1 302 Found\r\nlocation: //127.0.0.1:{second}/next\r\n\
             content-length: 0\r\n\r\n"
        )],
    );
    let target = serve(
        second,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nother".to_string()],
    );
    let relay = start_relay(relay_port, &[first, second]);

    let url = Url::parse(&format!("http://127.0.0.1:{first}/old")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"other", &response.body[..]);

    stop(relay);
    redirecting.join().unwrap();
    target.join().unwrap();
}

#[test]
fn the_command_prints_the_url_it_finally_fetched() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nmoved".to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let out = Command::new(env!("CARGO_BIN_EXE_wayfarer"))
        .args([
            "fetch",
            &format!("http://127.0.0.1:{web}/old"),
            "--relay",
            &format!("127.0.0.1:{relay_port}"),
        ])
        .output()
        .expect("could not run the binary");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        Some(format!("http://127.0.0.1:{web}/new 200 OK").as_str()),
        stdout.lines().next(),
        "{stdout}"
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_truncated_body_is_an_error_not_a_short_read() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\nonly a few"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let result = fetch(&format!("127.0.0.1:{relay_port}"), &url);

    assert!(result.is_err(), "a short body must not look complete");

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_truncated_chunked_body_is_an_error_not_a_short_read() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n\
             5\r\nhello\r\n"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let result = fetch(&format!("127.0.0.1:{relay_port}"), &url);

    let err = result.expect_err("a truncated chunked body must not look complete");
    assert!(
        err.to_string().contains("before the final chunk"),
        "unexpected error: {err}"
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_chunked_body_arrives_whole() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n\
             5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let response = fetch(&format!("127.0.0.1:{relay_port}"), &url).expect("fetch failed");

    assert_eq!(b"hello world", &response.body[..]);

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_body_over_the_limit_is_an_error_until_the_caller_raises_it() {
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world"
                .to_string(),
            "HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let tight = Limits {
        max_body: 8,
        ..Limits::default()
    };
    let refused = fetch_with(&format!("127.0.0.1:{relay_port}"), &url, tight);
    assert!(
        refused.is_err(),
        "a body past the limit must not be returned"
    );

    let raised = Limits {
        max_body: 11,
        ..Limits::default()
    };
    let response = fetch_with(&format!("127.0.0.1:{relay_port}"), &url, raised)
        .expect("the raised limit should allow the body");
    assert_eq!(b"hello world", &response.body[..]);

    stop(relay);
    server.join().unwrap();
}

/// Accepts one connection and then says nothing for ten seconds. Both stalls
/// below leave the socket open, so the client is waiting rather than reading an
/// end-of-stream.
fn hold_silently(port: u16) -> thread::JoinHandle<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(10));
        drop(socket);
    })
}

#[test]
fn a_stalled_origin_times_out_instead_of_hanging() {
    let web = free_port();
    let relay_port = free_port();
    let server = hold_silently(web);
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let options = Options {
        timeouts: Timeouts {
            read: Duration::from_millis(300),
            ..Timeouts::default()
        },
        ..Options::default()
    };

    let start = Instant::now();
    let err = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &url, &options)
        .expect_err("a silent origin must not look like a response");
    let elapsed = start.elapsed();

    assert_eq!(io::ErrorKind::TimedOut, err.kind(), "{err}");
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");

    stop(relay);
    drop(server);
}

#[test]
fn a_relay_that_never_answers_the_upgrade_times_out_at_connect() {
    let relay_port = free_port();
    let silent = hold_silently(relay_port);

    let url = Url::parse("http://127.0.0.1:1/").unwrap();
    let options = Options {
        timeouts: Timeouts {
            connect: Duration::from_millis(300),
            ..Timeouts::default()
        },
        ..Options::default()
    };

    let start = Instant::now();
    let err = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &url, &options)
        .expect_err("a relay that accepts and says nothing must not be waited on");
    let elapsed = start.elapsed();

    assert_eq!(io::ErrorKind::TimedOut, err.kind(), "{err}");
    assert!(err.to_string().contains("connect"), "{err}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");

    drop(silent);
}

#[test]
fn the_whole_fetch_is_bounded_even_when_each_stage_is_not() {
    let web = free_port();
    let relay_port = free_port();
    let server = hold_silently(web);
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();
    let options = Options {
        timeouts: Timeouts {
            total: Duration::from_millis(300),
            ..Timeouts::default()
        },
        ..Options::default()
    };

    let start = Instant::now();
    let err = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &url, &options)
        .expect_err("the whole fetch has a deadline of its own");
    let elapsed = start.elapsed();

    assert_eq!(io::ErrorKind::TimedOut, err.kind(), "{err}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");

    stop(relay);
    drop(server);
}

/// A private root and a leaf certificate for `name`, with the leaf's key. Minted
/// at test time rather than committed, so it never expires in the tree: the
/// client trusts the root because the test hands it over, not because it is in
/// the webpki set.
struct Fixture {
    root: Vec<u8>,
    leaf: Vec<u8>,
    key: Vec<u8>,
}

fn fixture_certificate(name: &str) -> Fixture {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(DnType::CommonName, "wayfarer test root");
    let root_key = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_key).unwrap();

    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, name.to_string());
    let key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, &root, &root_key).unwrap();

    Fixture {
        root: root.der().to_vec(),
        leaf: leaf.der().to_vec(),
        key: key.serialize_der(),
    }
}

/// Serves `responses` over TLS, one per connection, then exits the thread.
#[allow(deprecated)] // `builder` is the only spelling without naming a provider twice.
fn serve_tls(
    port: u16,
    cert: Vec<u8>,
    key: Vec<u8>,
    responses: Vec<String>,
) -> thread::JoinHandle<()> {
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .expect("the fixture certificate must be usable by rustls"),
    );
    thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        for response in responses {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            // A handshake the client refused leaves this connection broken, and
            // the cases below mean to see that rather than a panic here.
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
        }
    })
}

#[test]
fn fetches_an_https_body_through_the_relay() {
    // The 1.1.0 release was the one where https worked; before this case no
    // test ran the handshake at all.
    let fixture = fixture_certificate("127.0.0.1");
    let web = free_port();
    let relay_port = free_port();
    let server = serve_tls(
        web,
        fixture.leaf,
        fixture.key,
        vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("https://127.0.0.1:{web}/")).unwrap();
    let options = Options {
        roots: vec![fixture.root],
        ..Options::default()
    };
    let response = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &url, &options)
        .expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &response.body[..]);
    assert_eq!("https", response.url.scheme);
    assert!(
        response.timings.tls > Duration::ZERO,
        "the handshake must be timed: {:?}",
        response.timings
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_certificate_no_trust_store_holds_fails_at_the_tls_stage() {
    let fixture = fixture_certificate("127.0.0.1");
    let web = free_port();
    let relay_port = free_port();
    let server = serve_tls(
        web,
        fixture.leaf,
        fixture.key,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi".to_string()],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("https://127.0.0.1:{web}/")).unwrap();
    let err = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &url,
        &Options::default(),
    )
    .expect_err("an untrusted certificate must not produce a response");
    assert!(err.to_string().starts_with("tls:"), "{err}");

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_certificate_for_another_name_fails_even_though_its_root_is_trusted() {
    // The handshake is made for the URL's host, so this proves the name is
    // checked rather than the chain alone.
    let fixture = fixture_certificate("other.test");
    let web = free_port();
    let relay_port = free_port();
    let server = serve_tls(
        web,
        fixture.leaf,
        fixture.key,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi".to_string()],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("https://127.0.0.1:{web}/")).unwrap();
    let options = Options {
        roots: vec![fixture.root],
        ..Options::default()
    };
    let err = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &url, &options)
        .expect_err("a certificate for another name must not be accepted");
    assert!(err.to_string().starts_with("tls:"), "{err}");

    stop(relay);
    server.join().unwrap();
}
