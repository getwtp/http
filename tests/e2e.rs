//! End to end: this client, a real relay, a real HTTP server.
//!
//! The relay is the Node reference implementation, spawned as a child process,
//! because that is what the client will actually talk to.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use wayfarer_http::{
    fetch, fetch_with, fetch_with_options, Limits, Options, Request, Response, Timeouts, Url,
};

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

/// Reads a response body to its end through the `Read` it is.
fn slurp(response: &mut Response) -> Vec<u8> {
    let mut body = Vec::new();
    response
        .body
        .read_to_end(&mut body)
        .expect("could not read the body");
    body
}

/// The error a body ends with, which is where a truncated transfer shows up now
/// that the head is returned before the body is read.
fn slurp_err(response: &mut Response) -> io::Error {
    let mut body = Vec::new();
    response
        .body
        .read_to_end(&mut body)
        .expect_err("a body that is short must not read as complete")
}

fn stop(relay: Relay) {
    drop(relay);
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

/// `serve`, keeping the whole request head of every connection it answers: the
/// fields the caller set are only proven by what the origin received.
fn serve_capturing_heads(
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
            requests
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            socket.write_all(response.as_bytes()).unwrap();
            socket.flush().unwrap();
        }
    });
    (handle, seen)
}

/// An origin that sends the head and one byte-range worth of body, waits, and
/// only then sends the rest: a client that buffered the body would be seen
/// waiting for the second write.
fn serve_slowly(port: u16, first: &'static [u8], rest: &'static [u8], pause: Duration) {
    thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf);
        socket.write_all(first).unwrap();
        socket.flush().unwrap();
        thread::sleep(pause);
        let _ = socket.write_all(rest);
        let _ = socket.flush();
    });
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

/// The relay child, killed when it goes out of scope however the test ends.
///
/// A test that panics before `stop` used to leak the child, and the child holds
/// the stdout it inherited: the run that found the leak did not return at all
/// under a pipe, because the reader waited for an end that a dead test never
/// wrote. Holding the child in a guard means a red test ends like a green one.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_relay(port: u16, allow_ports: &[u16]) -> Relay {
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
            return Relay(child);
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &slurp(&mut response)[..]);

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
        fetch(&addr, &Request::get(&url)).expect("fetch failed");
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &slurp(&mut response)[..]);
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(b"hello world", &slurp(&mut response)[..]);
    assert_eq!(None, response.header("content-encoding"));
    assert_eq!(
        None,
        response.header("content-length"),
        "a decoded length is not knowable before the body is decoded"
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &slurp(&mut response)[..]);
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"moved", &slurp(&mut response)[..]);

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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"other", &slurp(&mut response)[..]);

    stop(relay);
    redirecting.join().unwrap();
    target.join().unwrap();
}

// The credential the caller sets is the caller's, and a redirect does not get to
// hand it to someone else. A hop within one origin is the same party, so the
// field goes on; a hop that leaves it — another port, another host, another
// scheme — is a different origin, and there the field is dropped for the rest of
// the chain rather than kept and replayed when the chain comes back.

#[test]
fn a_same_origin_redirect_keeps_the_authorization_header() {
    let web = free_port();
    let relay_port = free_port();
    let (server, seen) = serve_capturing_heads(
        web,
        vec![
            "HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nmoved".to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);

    let url = Url::parse(&format!("http://127.0.0.1:{web}/old")).unwrap();
    let request = Request::get(&url).header("Authorization", "Bearer t0ken");
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &request).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"moved", &slurp(&mut response)[..]);

    let heads = seen.lock().unwrap().clone();
    assert_eq!(2, heads.len(), "{heads:?}");
    assert!(
        carries(&heads[0], "authorization"),
        "the first hop must carry what the caller set: {}",
        heads[0]
    );
    assert!(
        carries(&heads[1], "authorization"),
        "a redirect within one origin must carry the credential on: {}",
        heads[1]
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_cross_origin_redirect_drops_the_authorization_header() {
    // An open redirect on an honest site is the common case: the attacker does
    // not read the field here, it chooses where the request goes next.
    let honest = free_port();
    let elsewhere = free_port();
    let relay_port = free_port();
    let (first_server, seen_first) = serve_capturing_heads(
        honest,
        vec![format!(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{elsewhere}/next\r\n\
             content-length: 0\r\n\r\n"
        )],
    );
    let (second_server, seen_second) = serve_capturing_heads(
        elsewhere,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nother".to_string()],
    );
    let relay = start_relay(relay_port, &[honest, elsewhere]);

    let url = Url::parse(&format!("http://127.0.0.1:{honest}/old")).unwrap();
    let request = Request::get(&url).header("Authorization", "Bearer t0ken");
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &request).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"other", &slurp(&mut response)[..]);

    let first = seen_first.lock().unwrap().clone();
    let second = seen_second.lock().unwrap().clone();
    assert_eq!(1, first.len(), "{first:?}");
    assert_eq!(1, second.len(), "{second:?}");
    assert!(
        carries(&first[0], "authorization"),
        "the credential must reach the origin the caller named: {}",
        first[0]
    );
    assert!(
        !carries(&second[0], "authorization"),
        "a redirect to another origin must not replay the credential: {}",
        second[0]
    );

    stop(relay);
    first_server.join().unwrap();
    second_server.join().unwrap();
}

#[test]
fn a_chain_that_leaves_the_origin_and_returns_does_not_resurrect_the_token() {
    // A -> B -> A is a cross-origin hop at step one. The request that comes back
    // to A is not the request that left it, so the token belongs to nobody.
    let a = free_port();
    let b = free_port();
    let relay_port = free_port();
    let (first_server, seen_a) = serve_capturing_heads(
        a,
        vec![
            format!("HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{b}/hop\r\ncontent-length: 0\r\n\r\n"),
            "HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nback".to_string(),
        ],
    );
    let (second_server, seen_b) = serve_capturing_heads(
        b,
        vec![format!(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{a}/back\r\ncontent-length: 0\r\n\r\n"
        )],
    );
    let relay = start_relay(relay_port, &[a, b]);

    let url = Url::parse(&format!("http://127.0.0.1:{a}/start")).unwrap();
    let request = Request::get(&url).header("Authorization", "Bearer t0ken");
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &request).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"back", &slurp(&mut response)[..]);

    let at_a = seen_a.lock().unwrap().clone();
    let at_b = seen_b.lock().unwrap().clone();
    assert_eq!(2, at_a.len(), "{at_a:?}");
    assert_eq!(1, at_b.len(), "{at_b:?}");
    assert!(carries(&at_a[0], "authorization"), "{}", at_a[0]);
    assert!(
        !carries(&at_b[0], "authorization"),
        "the first hop leaves the origin, so the token stops here: {}",
        at_b[0]
    );
    assert!(
        !carries(&at_a[1], "authorization"),
        "coming back is not the same request, so the token must not reappear: {}",
        at_a[1]
    );

    stop(relay);
    first_server.join().unwrap();
    second_server.join().unwrap();
}

#[test]
fn a_redirect_from_https_to_http_drops_the_authorization_header() {
    let fixture = fixture_certificate("127.0.0.1");
    let secure = free_port();
    let plain = free_port();
    let relay_port = free_port();
    let (first_server, seen_secure) = serve_tls_capturing(
        secure,
        fixture.leaf,
        fixture.key,
        vec![format!(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{plain}/next\r\ncontent-length: 0\r\n\r\n"
        )],
    );
    let (second_server, seen_plain) = serve_capturing_heads(
        plain,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nplain".to_string()],
    );
    let relay = start_relay(relay_port, &[secure, plain]);

    let url = Url::parse(&format!("https://127.0.0.1:{secure}/old")).unwrap();
    let request = Request::get(&url).header("Authorization", "Bearer t0ken");
    let options = Options {
        roots: vec![fixture.root],
        ..Options::default()
    };
    let mut response = fetch_with_options(&format!("127.0.0.1:{relay_port}"), &request, &options)
        .expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"plain", &slurp(&mut response)[..]);

    let secure = seen_secure.lock().unwrap().clone();
    let plain = seen_plain.lock().unwrap().clone();
    assert_eq!(1, secure.len(), "{secure:?}");
    assert_eq!(1, plain.len(), "{plain:?}");
    assert!(carries(&secure[0], "authorization"), "{}", secure[0]);
    assert!(
        !carries(&plain[0], "authorization"),
        "a downgrade to http is another origin, so the token must not follow: {}",
        plain[0]
    );

    stop(relay);
    first_server.join().unwrap();
    second_server.join().unwrap();
}

#[test]
fn a_cross_origin_redirect_drops_the_credentials_and_the_host_the_caller_set() {
    // The question is the caller-supplied field set, not one field: this crate
    // has no cookie jar of its own, so a `Cookie` the caller sets is the same
    // exposure as `Authorization`, and so is the proxy credential. A `Host` the
    // caller set names their target at the origin they aimed at, so it goes with
    // the credential rather than telling the next origin what that was.
    let honest = free_port();
    let elsewhere = free_port();
    let relay_port = free_port();
    let (first_server, _) = serve_capturing_heads(
        honest,
        vec![format!(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{elsewhere}/next\r\n\
             content-length: 0\r\n\r\n"
        )],
    );
    let (second_server, seen_second) = serve_capturing_heads(
        elsewhere,
        vec!["HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_string()],
    );
    let relay = start_relay(relay_port, &[honest, elsewhere]);

    let url = Url::parse(&format!("http://127.0.0.1:{honest}/old")).unwrap();
    let request = Request::get(&url)
        .header("Authorization", "Bearer t0ken")
        .header("Cookie", "session=s3cret")
        .header("Proxy-Authorization", "Basic cHJveHk=")
        .header("Host", "internal.vhost.test")
        // Not an identity: the caller asked for a range of the resource, and a
        // redirect to the resource it moved to still means that range.
        .header("Range", "bytes=0-4");
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &request).expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"ok", &slurp(&mut response)[..]);

    let second = seen_second.lock().unwrap().clone();
    assert_eq!(1, second.len(), "{second:?}");
    for field in ["authorization", "cookie", "proxy-authorization"] {
        assert!(
            !carries(&second[0], field),
            "{field} followed a redirect to another origin: {}",
            second[0]
        );
    }
    assert!(
        carries(&second[0], "range"),
        "a field that is not an identity must survive: {}",
        second[0]
    );
    assert!(
        !second[0].contains("internal.vhost.test"),
        "the host the caller aimed at the first origin went on: {}",
        second[0]
    );
    assert!(
        last_carries(&second[0], "host", &format!("127.0.0.1:{elsewhere}")),
        "the request to the new origin must name that origin: {}",
        second[0]
    );

    stop(relay);
    first_server.join().unwrap();
    second_server.join().unwrap();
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

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        Some(format!("http://127.0.0.1:{web}/new 200 OK").as_str()),
        stderr.lines().next(),
        "{stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "without --body nothing may reach stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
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
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url))
        .expect("the head arrives before the body does");
    let err = slurp_err(&mut response);
    assert_eq!(io::ErrorKind::UnexpectedEof, err.kind(), "{err}");
    assert!(err.to_string().contains("content-length"), "{err}");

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
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url))
        .expect("the head arrives before the body does");
    let err = slurp_err(&mut response);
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
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");

    assert_eq!(b"hello world", &slurp(&mut response)[..]);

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
    let refused = fetch_with(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        tight,
    );
    assert!(
        refused.is_err(),
        "a body past the limit must not be returned"
    );

    let raised = Limits {
        max_body: 11,
        ..Limits::default()
    };
    let mut response = fetch_with(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        raised,
    )
    .expect("the raised limit should allow the body");
    assert_eq!(b"hello world", &slurp(&mut response)[..]);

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
    let err = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        &options,
    )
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
    let err = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        &options,
    )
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
    let err = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        &options,
    )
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

/// `serve_tls`, keeping the whole request head of every connection it answers.
#[allow(deprecated)] // `builder` is the only spelling without naming a provider twice.
fn serve_tls_capturing(
    port: u16,
    cert: Vec<u8>,
    key: Vec<u8>,
    responses: Vec<String>,
) -> (thread::JoinHandle<()>, Arc<Mutex<Vec<String>>>) {
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .expect("the fixture certificate must be usable by rustls"),
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::clone(&seen);
    let handle = thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        for response in responses {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).unwrap_or(0);
            requests
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
        }
    });
    (handle, seen)
}

/// Whether a captured request head carries the field named `name`, in any case:
/// a field name is case-insensitive, so `authorization:` is the same field.
fn carries(head: &str, name: &str) -> bool {
    head.to_ascii_lowercase()
        .contains(&format!("{}:", name.to_ascii_lowercase()))
}

/// Whether the last field named `name` carries exactly `value`: a default this
/// crate writes and a field the caller set can both be present in a head only if
/// one is the other's override, so the last one is the one on the wire.
fn last_carries(head: &str, name: &str, value: &str) -> bool {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    head.lines()
        .rfind(|line| line.to_ascii_lowercase().starts_with(&prefix))
        .map(|line| line[prefix.len()..].trim() == value)
        .unwrap_or(false)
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
    let mut response = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        &options,
    )
    .expect("fetch failed");

    assert_eq!(200, response.status);
    assert_eq!(b"hello world", &slurp(&mut response)[..]);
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
        &Request::get(&url),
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
    let err = fetch_with_options(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url),
        &options,
    )
    .expect_err("a certificate for another name must not be accepted");
    assert!(err.to_string().starts_with("tls:"), "{err}");

    stop(relay);
    server.join().unwrap();
}

#[test]
fn the_first_byte_of_a_body_arrives_before_the_last() {
    // The property the crate promises and nothing tested: a body is read as it
    // arrives, so an origin that is still writing cannot hold the first byte
    // back until the last one lands.
    let web = free_port();
    let relay_port = free_port();
    serve_slowly(
        web,
        b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello",
        b" world",
        Duration::from_millis(600),
    );
    let relay = start_relay(relay_port, &[web]);
    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();

    let start = Instant::now();
    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");
    let mut first = [0u8; 5];
    response
        .body
        .read_exact(&mut first)
        .expect("the first bytes must arrive before the last");
    let first_at = start.elapsed();
    let rest = slurp(&mut response);
    let last_at = start.elapsed();

    assert_eq!(b"hello", &first);
    assert_eq!(b" world", &rest[..]);
    assert!(
        first_at < Duration::from_millis(500),
        "the first bytes were not streamed: {first_at:?}"
    );
    assert!(
        last_at >= Duration::from_millis(500),
        "the last bytes did not wait for the origin: {last_at:?}"
    );
    assert!(
        first_at + Duration::from_millis(200) < last_at,
        "first byte at {first_at:?}, last at {last_at:?}"
    );

    stop(relay);
}

#[test]
fn a_range_request_reaches_the_origin_and_a_206_comes_back() {
    let web = free_port();
    let relay_port = free_port();
    let (server, seen) = serve_capturing_heads(
        web,
        vec![
            "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 0-4/11\r\n\
             content-length: 5\r\nconnection: close\r\n\r\nhello"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);
    let url = Url::parse(&format!("http://127.0.0.1:{web}/big.bin")).unwrap();

    let mut response = fetch(
        &format!("127.0.0.1:{relay_port}"),
        &Request::get(&url).range(0, Some(4)),
    )
    .expect("fetch failed");

    assert_eq!(206, response.status);
    assert_eq!(Some("bytes 0-4/11"), response.header("content-range"));
    assert_eq!(b"hello", &slurp(&mut response)[..]);

    let heads = seen.lock().unwrap().clone();
    assert_eq!(1, heads.len(), "{heads:?}");
    assert!(
        heads[0].contains("Range: bytes=0-4\r\n"),
        "the range never reached the origin: {}",
        heads[0]
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn a_header_the_caller_sets_reaches_the_wire() {
    let web = free_port();
    let relay_port = free_port();
    let (server, seen) = serve_capturing_heads(
        web,
        vec!["HTTP/1.1 304 Not Modified\r\ncontent-length: 0\r\n\r\n".to_string()],
    );
    let relay = start_relay(relay_port, &[web]);
    let url = Url::parse(&format!("http://127.0.0.1:{web}/page")).unwrap();

    let request = Request::get(&url)
        .header("Host", "vhost.test")
        .header("If-None-Match", "\"abc\"");
    let mut response = fetch(&format!("127.0.0.1:{relay_port}"), &request).expect("fetch failed");

    assert_eq!(304, response.status);
    // A `304` carries no body however its head is written.
    assert_eq!(b"", &slurp(&mut response)[..]);

    let heads = seen.lock().unwrap().clone();
    assert_eq!(1, heads.len(), "{heads:?}");
    assert!(
        heads[0].contains("Host: vhost.test\r\n"),
        "the host the caller set was not sent: {}",
        heads[0]
    );
    assert!(
        !heads[0].contains(&format!("Host: 127.0.0.1:{web}")),
        "the url's host was sent as well: {}",
        heads[0]
    );
    assert!(
        heads[0].contains("If-None-Match: \"abc\"\r\n"),
        "the conditional header was not sent: {}",
        heads[0]
    );

    stop(relay);
    server.join().unwrap();
}

#[test]
fn the_command_streams_the_body_as_it_arrives() {
    // `--body` writes bytes, not a finished body: the first ones must be
    // readable while the origin is still writing the last ones.
    let web = free_port();
    let relay_port = free_port();
    serve_slowly(
        web,
        b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello",
        b" world",
        Duration::from_millis(1000),
    );
    let relay = start_relay(relay_port, &[web]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_wayfarer"))
        .args([
            "fetch",
            &format!("http://127.0.0.1:{web}/"),
            "--relay",
            &format!("127.0.0.1:{relay_port}"),
            "--body",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("could not run the binary");

    let mut out = child.stdout.take().expect("a piped stdout");
    let start = Instant::now();
    let mut first = [0u8; 5];
    out.read_exact(&mut first)
        .expect("the body must reach stdout as it arrives");
    let first_at = start.elapsed();
    let mut rest = Vec::new();
    out.read_to_end(&mut rest).expect("the rest of the body");

    let status = child.wait().expect("the command must exit");
    assert!(status.success(), "{status:?}");
    assert_eq!(b"hello", &first);
    assert_eq!(b" world", &rest[..]);
    assert!(
        first_at < Duration::from_millis(700),
        "--body did not stream: {first_at:?}"
    );

    stop(relay);
}

#[test]
fn a_transfer_encoding_header_in_any_case_is_decoded() {
    // `Transfer-Encoding: Chunked` is the same field value as `chunked`, and
    // reading a chunked body as read-until-close would hand the caller the chunk
    // framing itself.
    let web = free_port();
    let relay_port = free_port();
    let server = serve(
        web,
        vec![
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nconnection: close\r\n\r\n\
             5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                .to_string(),
        ],
    );
    let relay = start_relay(relay_port, &[web]);
    let url = Url::parse(&format!("http://127.0.0.1:{web}/")).unwrap();

    let mut response =
        fetch(&format!("127.0.0.1:{relay_port}"), &Request::get(&url)).expect("fetch failed");
    assert_eq!(b"hello world", &slurp(&mut response)[..]);

    stop(relay);
    server.join().unwrap();
}
