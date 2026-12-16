//! One HTTP/1.1 request over TLS, with streaming and honest framing.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

use crate::deadline::{Deadline, Timeouts};
use crate::socket::{Conn, Sock};
use crate::tls;
use crate::url::Url;

/// What one response is allowed to make this client allocate.
///
/// Every number bounded here arrives from the wire or from a compressed stream,
/// so each is checked before it reaches an allocation: a hostile origin can ask
/// for a terabyte in one chunk header or hand back a gzip bomb, and both have
/// to be an `io::Error` rather than an abort.
///
/// The defaults are generous for a page (64 MiB of body, 64 KiB of head) and
/// are meant to be raised deliberately, per call, when the caller knows what it
/// is fetching:
///
/// ```
/// # use wayfarer_http::http::Limits;
/// let big = Limits {
///     max_body: 2 << 30,
///     ..Limits::default()
/// };
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most bytes of body a response may deliver, after any content decoding.
    /// A single chunk may not reach past the remaining budget either, so no
    /// allocation here is sized from one number on the wire.
    pub max_body: usize,
    /// Most bytes of head: the status line, the header lines and any chunked
    /// trailer, all counted together.
    pub max_head: usize,
    /// Most header fields.
    pub max_headers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body: 64 * 1024 * 1024,
            max_head: 64 * 1024,
            max_headers: 256,
        }
    }
}

/// The whole policy of one fetch: what it may allocate and how long it may
/// wait.
///
/// The defaults are [`Limits::default`] and [`Timeouts::default`]. A caller that
/// needs more of either says so here, per call:
///
/// ```
/// # use std::time::Duration;
/// # use wayfarer_http::{Options, Timeouts};
/// let patient = Options {
///     timeouts: Timeouts {
///         read: Duration::from_secs(120),
///         ..Timeouts::default()
///     },
///     ..Options::default()
/// };
/// ```
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub limits: Limits,
    pub timeouts: Timeouts,
    /// DER-encoded roots to trust in addition to the webpki set: a private CA,
    /// or a fixture certificate in a test.
    pub roots: Vec<Vec<u8>>,
}

/// Most bytes of one chunk-size line, extensions included.
const MAX_CHUNK_LINE: usize = 1024;

#[derive(Debug, Default, Clone, Copy)]
pub struct Timings {
    pub connect: Duration,
    pub tls: Duration,
    pub ttfb: Duration,
    pub total: Duration,
}

/// TLS or plain, behind one interface, so the HTTP code does not branch.
enum Transport {
    Tls(Box<tls::Stream>),
    Plain(Box<Sock>),
}

impl Read for Transport {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Tls(s) => s.read(out),
            Transport::Plain(s) => s.read(out),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Tls(s) => s.write(data),
            Transport::Plain(s) => s.write(data),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Tls(s) => s.flush(),
            Transport::Plain(s) => s.flush(),
        }
    }
}

#[derive(Debug)]
pub struct Response {
    /// The URL the body came from: after redirects, the last one followed,
    /// rather than the one the caller asked for.
    pub url: Url,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timings: Timings,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The request this crate sends: one `GET`, no body. The `User-Agent` is built
/// from the crate's own version, so it cannot drift from `Cargo.toml` again.
fn request_head(url: &Url) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: wayfarer/{}\r\nAccept: */*\r\n\
         Accept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        url.path,
        url.authority(),
        env!("CARGO_PKG_VERSION"),
    )
}

fn stage<T>(r: io::Result<T>, name: &'static str) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// within [`Options::default`].
pub fn fetch(relay: &str, url: &Url) -> io::Result<Response> {
    fetch_with_options(relay, url, &Options::default())
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// within the default [`Timeouts`] and refusing to allocate more than `limits`.
pub fn fetch_with(relay: &str, url: &Url, limits: Limits) -> io::Result<Response> {
    fetch_with_options(
        relay,
        url,
        &Options {
            limits,
            ..Options::default()
        },
    )
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// under one policy for the bytes it may allocate and the time it may spend.
///
/// The whole-fetch deadline starts here and covers every redirect, so a chain
/// of slow hops cannot outlast `options.timeouts.total`.
pub fn fetch_with_options(relay: &str, url: &Url, options: &Options) -> io::Result<Response> {
    let deadline = Deadline::after(options.timeouts.total);
    let mut current = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let response = fetch_once(relay, &current, options, deadline)?;
        if !(300..400).contains(&(response.status as u32)) {
            return Ok(response);
        }
        let Some(location) = response.header("location") else {
            return Ok(response);
        };
        current = join(&current, location)?;
    }
    Err(io::Error::other("too many redirects"))
}

const MAX_REDIRECTS: usize = 5;

/// Resolves a `Location` header against the URL that produced it, as RFC 3986
/// §5.3 does: a reference is a path, a query, or both, and only the parts it
/// names are replaced. Anything else resolves it against the wrong resource —
/// `//other.example/x` as a path on the original host, `#frag` as a path, a
/// query-only reference against the wrong path.
fn join(base: &Url, location: &str) -> io::Result<Url> {
    let location = location.trim();
    // A request carries no fragment, so a reference's fragment only matters for
    // what it says about the rest: `#frag` alone names the same resource.
    let reference = match location.split_once('#') {
        Some((before, _)) => before,
        None => location,
    };

    if reference.is_empty() {
        return Ok(base.clone());
    }
    if let Some(authority) = reference.strip_prefix("//") {
        return Url::parse(&format!("{}://{authority}", base.scheme))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
    if has_scheme(reference) {
        return Url::parse(reference).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }

    let (base_path, base_query) = split_query(&base.path);
    let (ref_path, ref_query) = split_query(reference);
    let path = if ref_path.is_empty() {
        base_path.to_string()
    } else if ref_path.starts_with('/') {
        remove_dot_segments(ref_path)
    } else {
        let dir = match base_path.rfind('/') {
            Some(i) => &base_path[..=i],
            None => "/",
        };
        remove_dot_segments(&format!("{dir}{ref_path}"))
    };
    // A reference with a path replaces the query even when it names none.
    let query = if ref_path.is_empty() {
        ref_query.or(base_query)
    } else {
        ref_query
    };
    Ok(Url {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path: match query {
            Some(query) => format!("{path}?{query}"),
            None => path,
        },
    })
}

/// Whether a reference starts with a scheme, so that a path that merely contains
/// `://` is not mistaken for an absolute URL.
fn has_scheme(reference: &str) -> bool {
    match reference.split_once("://") {
        Some((scheme, _)) => {
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        None => false,
    }
}

fn split_query(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    }
}

/// Removes `.` and `..` segments (RFC 3986 §5.2.4). The path is always absolute
/// here, so a `..` above the root is dropped rather than kept.
fn remove_dot_segments(path: &str) -> String {
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for (i, segment) in path.split('/').enumerate() {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            // The first segment of an absolute path is the empty string before
            // the root; any later empty segment is a double slash the server
            // wrote, and it is requested as written.
            "" if i == 0 => {}
            _ => segments.push(segment),
        }
    }
    let mut out = format!("/{}", segments.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn fetch_once(
    relay: &str,
    url: &Url,
    options: &Options,
    deadline: Deadline,
) -> io::Result<Response> {
    let limits = options.limits;
    let start = Instant::now();

    let conn = stage(Conn::open(relay, options.timeouts, deadline), "connect")?;
    let connect = start.elapsed();

    let sock = stage(conn.open_stream(&url.host, url.port), "open stream")?;

    let tls_start = Instant::now();
    let stream = if url.scheme == "https" {
        let handshake = options.timeouts.tls.min(deadline.remaining()?);
        Transport::Tls(Box::new(stage(
            tls::connect(sock, &url.host, &options.roots, handshake),
            "tls",
        )?))
    } else {
        Transport::Plain(Box::new(sock))
    };
    let tls_time = tls_start.elapsed();

    let mut stream = BufReader::new(stream);
    let request = request_head(url);
    stream.get_mut().write_all(request.as_bytes())?;
    stream.get_mut().flush()?;

    let Head {
        status,
        reason,
        mut headers,
    } = stage(read_head(&mut stream, &limits), "headers")?;
    let mut ttfb = None;

    let mut body = Vec::new();
    let chunked = headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    // `transfer-encoding` wins over `content-length`, so a head that declares a
    // length it does not use is not a framing error.
    let length = if chunked {
        None
    } else {
        content_length(&headers)?
    };

    if chunked {
        stage(
            read_chunked(&mut stream, &mut body, &mut ttfb, start, &limits),
            "chunked body",
        )?;
    } else if let Some(len) = length {
        if len > limits.max_body {
            return Err(body_over_limit(limits.max_body));
        }
        let mut buf = [0u8; 16 * 1024];
        while body.len() < len {
            let n = stage(stream.read(&mut buf), "body")?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before content-length was satisfied",
                ));
            }
            ttfb.get_or_insert_with(|| start.elapsed());
            body.extend_from_slice(&buf[..n]);
        }
    } else {
        // No framing at all: the connection close is the terminator. Many servers
        // close without a TLS close_notify, which rustls reports as an unexpected
        // EOF. Tolerating it here is safe because there is no length to truncate.
        // Where a length or chunk framing exists, a short read is still an error.
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if n > limits.max_body - body.len() {
                        return Err(body_over_limit(limits.max_body));
                    }
                    ttfb.get_or_insert_with(|| start.elapsed());
                    body.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => break,
                Err(e) => return Err(e),
            }
        }
    }

    let encoding = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.to_ascii_lowercase());
    if encoding.as_deref() == Some("gzip") {
        body = stage(gunzip(&body, limits.max_body), "gzip body")?;
        // The head goes back out describing the bytes the caller now holds: the
        // body is no longer encoded, so no encoding is claimed, and a declared
        // length is corrected to the decoded one instead of describing the
        // compressed stream it came from.
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-encoding"));
        for (name, value) in headers.iter_mut() {
            if name.eq_ignore_ascii_case("content-length") {
                *value = body.len().to_string();
            }
        }
    }

    Ok(Response {
        url: url.clone(),
        status,
        reason,
        headers,
        body,
        timings: Timings {
            connect,
            tls: tls_time,
            ttfb: ttfb.unwrap_or_else(|| start.elapsed()),
            total: start.elapsed(),
        },
    })
}

#[derive(Debug)]
struct Head {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

/// The declared body length, refusing a head that declares one twice with
/// different values or one that is not a plain decimal number — either would
/// otherwise be read as "no framing" and terminate the body at connection close.
fn content_length(headers: &[(String, String)]) -> io::Result<Option<usize>> {
    let mut declared = None;
    for (_, value) in headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad content-length: {value:?}"),
            ));
        }
        let parsed = value.parse::<usize>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad content-length: {value:?}"),
            )
        })?;
        if declared.is_some_and(|seen| seen != parsed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "conflicting content-length headers",
            ));
        }
        declared = Some(parsed);
    }
    Ok(declared)
}

/// Reads one line as bytes, drawing its size down from `budget` and refusing to
/// grow the line past what is left — the head and the chunk-size line both
/// arrive from a peer that may never send a newline.
///
/// The line stays bytes: a header field value legally carries `obs-text`
/// (0x80–0xFF), so a latin-1 filename in `content-disposition` is a response
/// that renders fine and must not fail the fetch. Callers decode field values
/// lossily instead of refusing the head.
fn read_line_limited<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    budget: &mut usize,
) -> io::Result<usize> {
    let room = *budget;
    line.clear();
    reader.take(room as u64 + 1).read_until(b'\n', line)?;
    if line.len() > room {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("response line exceeds the {room}-byte head limit"),
        ));
    }
    *budget -= line.len();
    Ok(line.len())
}

/// A head line that is neither a field nor a continuation of one: the head is
/// malformed, and dropping the line would hide a field that governs framing.
fn malformed_header(line: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("malformed header line: {line:?}"),
    )
}

/// Reads the response head, skipping interim `1xx` responses: a `100 Continue`
/// or a `103 Early Hints` is followed by the head the caller asked for, and
/// returning one as the answer leaves the real response unread in the stream.
///
/// `101 Switching Protocols` is not skipped, because it ends the HTTP/1.1
/// exchange rather than preceding another head; this crate sends no `Upgrade`
/// and never parses what follows a switch.
fn read_head<R: BufRead>(reader: &mut R, limits: &Limits) -> io::Result<Head> {
    // One budget for the whole chain: an interim head is as attacker-controlled
    // as the final one, so an unbounded count of them must not be free.
    let mut budget = limits.max_head;
    loop {
        let head = read_one_head(reader, limits, &mut budget)?;
        if (100..200).contains(&head.status) && head.status != 101 {
            continue;
        }
        return Ok(head);
    }
}

fn read_one_head<R: BufRead>(
    reader: &mut R,
    limits: &Limits,
    budget: &mut usize,
) -> io::Result<Head> {
    let mut bytes = Vec::new();
    read_line_limited(reader, &mut bytes, budget)?;
    let status_line = String::from_utf8_lossy(&bytes);
    let status_line = status_line.trim_end();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad status line: {status_line:?}"),
        ));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad status code"))?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut bytes = Vec::new();
    loop {
        if read_line_limited(reader, &mut bytes, budget)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        // A folded line is CRLF followed by SP or HTAB and continues the field
        // above it (RFC 9112 §5.2). It is unfolded here rather than rejected,
        // because the field the server meant is the value across both lines:
        // a continuation that became its own line, or vanished, would change
        // what the head says.
        if line.starts_with(' ') || line.starts_with('\t') {
            let continuation = line.trim_start();
            match headers.last_mut() {
                Some((_, value)) if value.is_empty() => value.push_str(continuation),
                Some((_, value)) => {
                    value.push(' ');
                    value.push_str(continuation);
                }
                None => return Err(malformed_header(line)),
            }
            continue;
        }
        if headers.len() >= limits.max_headers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("response has more than {} headers", limits.max_headers),
            ));
        }
        let (name, value) = line.split_once(':').ok_or_else(|| malformed_header(line))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(Head {
        status,
        reason,
        headers,
    })
}

fn body_over_limit(limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("response body exceeds the {limit}-byte limit"),
    )
}

/// Expands a gzip body, refusing to decode past `max` bytes: a small stream can
/// ask for a great deal of memory, and the cap has to come before the alloc.
fn gunzip(compressed: &[u8], max: usize) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed)
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut decoded)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if decoded.len() > max {
        return Err(body_over_limit(max));
    }
    Ok(decoded)
}

fn read_chunked<R: BufRead>(
    reader: &mut R,
    body: &mut Vec<u8>,
    ttfb: &mut Option<Duration>,
    start: Instant,
    limits: &Limits,
) -> io::Result<()> {
    loop {
        let mut line = Vec::new();
        let mut line_budget = MAX_CHUNK_LINE;
        if read_line_limited(reader, &mut line, &mut line_budget)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunked body ended before the final chunk",
            ));
        }
        let line = String::from_utf8_lossy(&line);
        let size_text = line.trim().split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad chunk size: {size_text:?}"),
            )
        })?;
        if size == 0 {
            // Trailer section, ends with a blank line.
            let mut budget = limits.max_head;
            loop {
                let mut trailer = Vec::new();
                if read_line_limited(reader, &mut trailer, &mut budget)? == 0
                    || trailer.iter().all(|&b| b == b'\r' || b == b'\n')
                {
                    break;
                }
            }
            break;
        }
        if size > limits.max_body - body.len() {
            return Err(body_over_limit(limits.max_body));
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk)?;
        ttfb.get_or_insert_with(|| start.elapsed());
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk data is not followed by CRLF",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn chunked(raw: &str) -> io::Result<Vec<u8>> {
        chunked_with(raw, Limits::default())
    }

    fn chunked_with(raw: &str, limits: Limits) -> io::Result<Vec<u8>> {
        let mut reader = BufReader::new(Cursor::new(raw));
        let mut body = Vec::new();
        let mut ttfb = None;
        read_chunked(&mut reader, &mut body, &mut ttfb, Instant::now(), &limits)?;
        Ok(body)
    }

    #[test]
    fn the_user_agent_carries_the_crate_version() {
        let url = Url::parse("http://example.com/a").unwrap();
        let head = request_head(&url);
        assert!(
            head.contains(&format!(
                "User-Agent: wayfarer/{}\r\n",
                env!("CARGO_PKG_VERSION")
            )),
            "{head}"
        );
        assert!(head.starts_with("GET /a HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Host: example.com\r\n"), "{head}");
        // A head is CRLF-terminated; a bare LF is not an HTTP request.
        assert!(head.ends_with("\r\n\r\n"), "{head:?}");
        assert!(
            !head.replace("\r\n", "").contains('\n'),
            "a bare LF in the request head: {head:?}"
        );
    }

    #[test]
    fn parses_status_and_headers() {
        let raw = "HTTP/1.1 302 Found\r\nlocation: /next\r\ncontent-length: 0\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw));
        let head = read_head(&mut reader, &Limits::default()).unwrap();
        assert_eq!(head.status, 302);
        assert_eq!(head.reason, "Found");
        assert_eq!(head.headers.len(), 2);
        assert_eq!(head.headers[0].0, "location");
    }

    #[test]
    fn decodes_chunked_with_trailers() {
        let body = chunked("5\r\nhello\r\n6\r\n world\r\n0\r\nx-trace: 1\r\n\r\n").unwrap();
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn a_chunked_body_that_ends_early_is_an_error() {
        let err = chunked("5\r\nhello\r\n").unwrap_err();
        assert_eq!(io::ErrorKind::UnexpectedEof, err.kind());
        assert!(err.to_string().contains("before the final chunk"), "{err}");
    }

    #[test]
    fn a_chunk_larger_than_the_body_limit_is_an_error() {
        // 0xfffffffffff is a legal parse on a 64-bit target and about 16 TiB of
        // allocation, which used to abort the process before it was refused.
        let err = chunked("fffffffffff\r\n").unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("exceeds the"), "{err}");
    }

    #[test]
    fn a_body_over_the_body_limit_is_an_error() {
        let limits = Limits {
            max_body: 8,
            ..Limits::default()
        };
        let err = chunked_with("5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n", limits).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("8-byte limit"), "{err}");
    }

    #[test]
    fn a_chunk_terminator_that_is_not_crlf_is_an_error() {
        let err = chunked("5\r\nhelloXX0\r\n\r\n").unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("not followed by CRLF"), "{err}");
    }

    #[test]
    fn refuses_a_head_past_the_head_limit() {
        let raw = format!("HTTP/1.1 200 OK\r\nx-long: {}\r\n\r\n", "a".repeat(200));
        let limits = Limits {
            max_head: 64,
            ..Limits::default()
        };
        let mut reader = BufReader::new(Cursor::new(raw));
        let err = read_head(&mut reader, &limits).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("head limit"), "{err}");
    }

    #[test]
    fn refuses_more_headers_than_the_header_limit() {
        let raw = "HTTP/1.1 200 OK\r\na: 1\r\nb: 2\r\nc: 3\r\n\r\n";
        let limits = Limits {
            max_headers: 2,
            ..Limits::default()
        };
        let mut reader = BufReader::new(Cursor::new(raw));
        let err = read_head(&mut reader, &limits).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("more than 2 headers"), "{err}");
    }

    #[test]
    fn refuses_a_content_length_that_is_not_a_number() {
        let headers = vec![("content-length".to_string(), "1e6".to_string())];
        assert!(content_length(&headers).is_err());
    }

    #[test]
    fn refuses_conflicting_content_lengths() {
        let headers = vec![
            ("content-length".to_string(), "10".to_string()),
            ("Content-Length".to_string(), "11".to_string()),
        ];
        assert!(content_length(&headers).is_err());
    }

    #[test]
    fn accepts_a_repeated_identical_content_length() {
        let headers = vec![
            ("content-length".to_string(), "10".to_string()),
            ("content-length".to_string(), "10".to_string()),
        ];
        assert_eq!(content_length(&headers).unwrap(), Some(10));
    }

    #[test]
    fn refuses_a_gzip_bomb_past_the_decode_limit() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 1024 * 1024]).unwrap();
        let bomb = encoder.finish().unwrap();
        assert!(
            bomb.len() < 4096,
            "the bomb should be small: {}",
            bomb.len()
        );

        let err = gunzip(&bomb, 64 * 1024).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("exceeds the"), "{err}");
        assert_eq!(gunzip(&bomb, 1024 * 1024).unwrap().len(), 1024 * 1024);
    }

    #[test]
    fn resolves_relative_redirects() {
        let base = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(join(&base, "/root").unwrap().path, "/root");
        assert_eq!(join(&base, "sibling").unwrap().path, "/a/sibling");
        assert_eq!(
            join(&base, "https://other.test/z").unwrap().host,
            "other.test"
        );
    }

    #[test]
    fn a_protocol_relative_location_takes_a_new_host() {
        let base = Url::parse("https://example.com/a/b").unwrap();
        let target = join(&base, "//other.example/x?y=1").unwrap();
        assert_eq!(target.scheme, "https");
        assert_eq!(target.host, "other.example");
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/x?y=1");
    }

    #[test]
    fn a_fragment_only_location_is_the_same_resource() {
        let base = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(join(&base, "#frag").unwrap(), base);
        assert_eq!(join(&base, "").unwrap(), base);
    }

    #[test]
    fn a_query_only_location_replaces_the_query_on_the_same_path() {
        let base = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(join(&base, "?page=2").unwrap().path, "/a/b?page=2");
        assert_eq!(join(&base, "?page=2#top").unwrap().path, "/a/b?page=2");
    }

    #[test]
    fn a_relative_location_drops_the_base_query() {
        let base = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(join(&base, "sibling?").unwrap().path, "/a/sibling?");
        let plain = Url::parse("https://example.com/a/b?x=1").unwrap();
        assert_eq!(join(&plain, "sibling").unwrap().path, "/a/sibling");
    }

    #[test]
    fn dot_segments_are_removed_before_the_request() {
        let base = Url::parse("https://example.com/a/b/c").unwrap();
        assert_eq!(join(&base, "../up").unwrap().path, "/a/up");
        assert_eq!(join(&base, "./here").unwrap().path, "/a/b/here");
        assert_eq!(join(&base, "/x/./y/../z").unwrap().path, "/x/z");
        assert_eq!(join(&base, "../../../../top").unwrap().path, "/top");
        assert_eq!(join(&base, "/dir/").unwrap().path, "/dir/");
    }

    #[test]
    fn a_path_containing_a_scheme_separator_is_still_a_path() {
        let base = Url::parse("https://example.com/a").unwrap();
        assert_eq!(join(&base, "/a/b://c").unwrap().path, "/a/b://c");
    }

    #[test]
    fn rejects_a_bad_status_line() {
        let raw = "not http\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw));
        assert!(read_head(&mut reader, &Limits::default()).is_err());
    }

    fn head(raw: &[u8]) -> io::Result<Head> {
        let mut reader = BufReader::new(Cursor::new(raw));
        read_head(&mut reader, &Limits::default())
    }

    #[test]
    fn accepts_a_field_value_that_is_not_utf8() {
        // "café" written as latin-1: obs-text is legal in a field value, and
        // refusing it failed the whole fetch over one byte a browser renders.
        let mut raw = b"HTTP/1.1 200 OK\r\ncontent-disposition: filename=\"caf".to_vec();
        raw.push(0xe9);
        raw.extend_from_slice(b".txt\"\r\n\r\n");

        let head = head(&raw).unwrap();
        assert_eq!(head.headers[0].0, "content-disposition");
        assert!(
            head.headers[0].1.contains("caf\u{fffd}.txt"),
            "{}",
            head.headers[0].1
        );
    }

    #[test]
    fn accepts_a_non_utf8_reason_phrase() {
        let mut raw = b"HTTP/1.1 404 Caf".to_vec();
        raw.push(0xe9);
        raw.extend_from_slice(b"\r\ncontent-length: 0\r\n\r\n");
        assert_eq!(head(&raw).unwrap().status, 404);
    }

    #[test]
    fn unfolds_a_folded_header_into_the_field_above_it() {
        let raw = b"HTTP/1.1 200 OK\r\nx-note: one\r\n  two\r\ncontent-length: 0\r\n\r\n";
        let head = head(raw).unwrap();
        assert_eq!(head.headers.len(), 2);
        assert_eq!(
            head.headers[0],
            ("x-note".to_string(), "one two".to_string())
        );
    }

    #[test]
    fn a_head_line_with_no_colon_is_malformed() {
        let raw = b"HTTP/1.1 200 OK\r\nthis is not a header\r\n\r\n";
        let err = head(raw).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("malformed header line"), "{err}");
    }

    #[test]
    fn skips_an_interim_response_before_the_real_head() {
        // Cloudflare and others send 103 Early Hints before the head; reading it
        // as the answer returned a 103 with no body and left the 200 unread.
        let raw = b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n\
                    HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi";
        let head = head(raw).unwrap();
        assert_eq!(200, head.status);
        assert_eq!(head.headers.len(), 1);
        assert_eq!(head.headers[0].0, "content-length");
    }

    #[test]
    fn skips_a_continue_before_the_real_head() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi";
        assert_eq!(200, head(raw).unwrap().status);
    }

    #[test]
    fn a_switching_protocols_head_is_final() {
        // 101 ends the HTTP/1.1 exchange; skipping it would parse the switched
        // protocol's bytes as a head.
        let raw = b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n";
        assert_eq!(101, head(raw).unwrap().status);
    }

    #[test]
    fn a_folded_line_before_any_field_is_malformed() {
        let raw = b"HTTP/1.1 200 OK\r\n  orphaned\r\n\r\n";
        let err = head(raw).unwrap_err();
        assert!(err.to_string().contains("malformed header line"), "{err}");
    }
}
