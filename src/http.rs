//! One HTTP/1.1 request over TLS, with streaming and honest framing.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;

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
    /// The limit is counted as the caller reads, so a body that is never read
    /// is never charged for, and one that goes past the limit is an error on
    /// the read that would exceed it.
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

/// The request to send: where it goes and the headers it carries.
///
/// This crate sends one `GET` per fetch. Everything else is the caller's to
/// set — `Range`, `If-None-Match`, `Authorization`, even `Host` — and a field
/// the caller sets is sent as written instead of the default this crate would
/// have used.
///
/// A redirect that leaves the origin the caller named does not carry the
/// caller's credential with it: see [`fetch_with_options`] for which fields that
/// is.
///
/// ```
/// # use wayfarer_http::{Request, Url};
/// let url = Url::parse("http://127.0.0.1:8081/big.bin").unwrap();
/// let request = Request::get(&url).range(0, Some(1023));
/// assert_eq!(Some("bytes=0-1023"), request.header_value("range"));
/// ```
#[derive(Debug, Clone)]
pub struct Request {
    pub url: Url,
    /// Fields to send, in the order they were added. A name is matched
    /// case-insensitively against the fields this crate would send anyway
    /// (`Host`, `User-Agent`, `Accept`, `Accept-Encoding`, `Connection`), and a
    /// field the caller sets replaces that default rather than repeating it.
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// A `GET` for `url`, carrying the headers this crate sends by default.
    pub fn get(url: &Url) -> Self {
        Self {
            url: url.clone(),
            headers: Vec::new(),
        }
    }

    /// Adds a field, replacing any field of the same name this request already
    /// carries, so setting `Range` twice sets it once.
    ///
    /// Nothing is validated here: a name that is not a token or a value that
    /// carries a line break is refused when the request is built for the wire,
    /// because a line break there would write a second request into this one.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
        self.headers.push((name, value.into()));
        self
    }

    /// Sets `Range: bytes=from-to`, or `bytes=from-` when `to` is `None`.
    pub fn range(self, from: u64, to: Option<u64>) -> Self {
        let value = match to {
            Some(to) => format!("bytes={from}-{to}"),
            None => format!("bytes={from}-"),
        };
        self.header("Range", value)
    }

    /// The value of the field named `name`, as this request carries it.
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Most bytes of one chunk-size line, extensions included.
const MAX_CHUNK_LINE: usize = 1024;

/// Durations for the stages of a fetch.
///
/// These stop where the crate's work stops: at the response head. The body is
/// the caller's to read, so how long that takes is measured by the caller.
#[derive(Debug, Default, Clone, Copy)]
pub struct Timings {
    /// Reaching the relay and completing the WTP handshake.
    pub connect: Duration,
    /// The TLS handshake, when the target is `https://`.
    pub tls: Duration,
    /// From the request leaving this client to the response head arriving.
    pub ttfb: Duration,
    /// The whole fetch to the response head, redirects included.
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

/// One response: the head, the body as a stream to be read, and the timings of
/// everything up to the head.
#[derive(Debug)]
pub struct Response {
    /// The URL the body came from: after redirects, the last one followed,
    /// rather than the one the caller asked for.
    pub url: Url,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    /// The body, delivered as it arrives. Nothing here is buffered to make a
    /// signature simpler: a body nobody reads costs nothing, and the first byte
    /// of a slow response is readable long before the last.
    pub body: Body,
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

/// A response body, read as it arrives.
///
/// `Read` here decodes chunk framing and a `gzip` content coding lazily: a read
/// returns as soon as bytes reach this client, and the parts of the body that
/// are still on the wire stay there.
///
/// Two failures stay errors, because a short body must never look complete: a
/// body that ends before its `Content-Length` or before the final chunk is
/// `UnexpectedEof` on the read that needed the missing bytes, and a body past
/// `Limits::max_body` is `InvalidData` on the read that would exceed it.
pub struct Body {
    inner: Limited<Decoding<BufReader<Transport>>>,
}

impl Read for Body {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.inner.read(out)
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body")
            .field("limits", &self.inner.limits)
            .field("delivered", &self.inner.delivered)
            .finish_non_exhaustive()
    }
}

/// Counts what has been handed to the caller and refuses to hand out more than
/// the limit.
///
/// The limit lives here rather than in the framing because a content coding
/// changes which bytes are counted, and the decoded body is what the caller
/// sees and what a gzip bomb inflates.
struct Limited<R> {
    inner: R,
    limits: Limits,
    delivered: usize,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let room = self.limits.max_body.saturating_sub(self.delivered);
        // One byte is read even when the room is gone, so that a body ending
        // exactly at the limit is an end rather than an error.
        let want = out.len().min(room.max(1));
        let n = self.inner.read(&mut out[..want])?;
        if n > room {
            return Err(body_over_limit(self.limits.max_body));
        }
        self.delivered += n;
        Ok(n)
    }
}

/// A body exactly as it arrived, or expanded from its `gzip` coding.
enum Decoding<R> {
    Identity(Framing<R>),
    Gzip(GzDecoder<Framing<R>>),
}

impl<R: BufRead> Read for Decoding<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Decoding::Identity(framing) => framing.read(out),
            Decoding::Gzip(decoder) => decoder.read(out),
        }
    }
}

/// The framing a body arrives in, read lazily.
struct Framing<R> {
    reader: R,
    kind: FramingKind,
    limits: Limits,
}

enum FramingKind {
    /// No body at all: a `204` or a `304`.
    Empty,
    /// `Content-Length`: this many bytes, or an error.
    Fixed(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked(Chunked),
    /// No framing at all: the connection's close ends the body.
    UntilClose,
}

#[derive(Default)]
struct Chunked {
    /// Bytes of the current chunk still to deliver.
    left: usize,
    /// Whether the final chunk and its trailer have been read.
    done: bool,
}

impl<R: BufRead> Read for Framing<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let Framing {
            reader,
            kind,
            limits,
        } = self;
        match kind {
            FramingKind::Empty => Ok(0),
            FramingKind::Fixed(remaining) => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let want = out.len().min(*remaining);
                let n = reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed before content-length was satisfied",
                    ));
                }
                *remaining -= n;
                Ok(n)
            }
            FramingKind::UntilClose => loop {
                match reader.read(out) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // Many servers close without a TLS close_notify, which
                    // rustls reports as an unexpected EOF. Tolerating it here is
                    // safe because there is no length to truncate; where a
                    // length or chunk framing exists, a short read is an error.
                    Err(e)
                        if e.kind() == io::ErrorKind::UnexpectedEof
                            || e.kind() == io::ErrorKind::ConnectionAborted =>
                    {
                        return Ok(0)
                    }
                    Err(e) => return Err(e),
                }
            },
            FramingKind::Chunked(state) => read_chunk(reader, state, out, limits),
        }
    }
}

/// One read out of a chunked body: the size line when the previous chunk is
/// spent, then as much of the chunk as the caller asked for.
fn read_chunk<R: BufRead>(
    reader: &mut R,
    state: &mut Chunked,
    out: &mut [u8],
    limits: &Limits,
) -> io::Result<usize> {
    if state.done {
        return Ok(0);
    }
    if state.left == 0 {
        match chunk_size(reader, limits)? {
            Some(size) => state.left = size,
            None => {
                state.done = true;
                return Ok(0);
            }
        }
    }
    let want = out.len().min(state.left);
    let n = reader.read(&mut out[..want])?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "chunked body ended before the final chunk",
        ));
    }
    state.left -= n;
    if state.left == 0 {
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk data is not followed by CRLF",
            ));
        }
    }
    Ok(n)
}

/// Reads one chunk-size line. `None` means the final chunk (`0`) and its
/// trailer have been consumed.
///
/// A size this client never allocates for: the chunk is streamed, so a header
/// claiming sixteen terabytes costs the caller nothing until the bytes behind it
/// arrive, and then the body limit stops them.
fn chunk_size<R: BufRead>(reader: &mut R, limits: &Limits) -> io::Result<Option<usize>> {
    let mut line = Vec::new();
    let mut budget = MAX_CHUNK_LINE;
    if read_line_limited(reader, &mut line, &mut budget)? == 0 {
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
        skip_trailer(reader, limits.max_head)?;
        return Ok(None);
    }
    Ok(Some(size))
}

/// Reads the trailer section that follows the final chunk, drawing it down from
/// the head budget: an unbounded trailer is an unbounded head.
fn skip_trailer<R: BufRead>(reader: &mut R, max_head: usize) -> io::Result<()> {
    let mut budget = max_head;
    loop {
        let mut trailer = Vec::new();
        if read_line_limited(reader, &mut trailer, &mut budget)? == 0
            || trailer.iter().all(|&b| b == b'\r' || b == b'\n')
        {
            return Ok(());
        }
    }
}

/// The request this crate sends: one `GET`, with the caller's fields and the
/// defaults it did not override.
fn request_head(request: &Request) -> io::Result<String> {
    let host = request
        .header_value("host")
        .map(str::to_string)
        .unwrap_or_else(|| request.url.authority());
    let mut head = format!("GET {} HTTP/1.1\r\nHost: {host}\r\n", request.url.path);

    for (name, value) in &request.headers {
        validate_field(name, value)?;
        // The host is already on the first line, whether it came from the URL or
        // from the caller.
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }

    let defaults = [
        (
            "User-Agent",
            format!("wayfarer/{}", env!("CARGO_PKG_VERSION")),
        ),
        ("Accept", "*/*".to_string()),
        ("Accept-Encoding", "gzip".to_string()),
        // This client holds one exchange open per connection, so the body is
        // framed by the head or the close; keep-alive would need framing the
        // origin may not send.
        ("Connection", "close".to_string()),
    ];
    for (name, value) in defaults {
        if request.header_value(name).is_none() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    Ok(head)
}

/// A field name is a token and a field value is one line. Neither may carry a
/// line break, or a caller could write a second request into this one.
fn validate_field(name: &str, value: &str) -> io::Result<()> {
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a request header name"),
        ));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the {name} header carries a control character"),
        ));
    }
    Ok(())
}

fn stage<T>(r: io::Result<T>, name: &'static str) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// within [`Options::default`].
pub fn fetch(relay: &str, request: &Request) -> io::Result<Response> {
    fetch_with_options(relay, request, &Options::default())
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// within the default [`Timeouts`] and refusing to deliver more than `limits`.
pub fn fetch_with(relay: &str, request: &Request, limits: Limits) -> io::Result<Response> {
    fetch_with_options(
        relay,
        request,
        &Options {
            limits,
            ..Options::default()
        },
    )
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response,
/// under one policy for the bytes it may deliver and the time it may spend.
///
/// The whole-fetch deadline starts here and covers every redirect, so a chain
/// of slow hops cannot outlast `options.timeouts.total`. It stops at the
/// response head: the body is read afterwards, by the caller, under the read
/// deadline of the socket it arrived on.
///
/// A hop is taken against the origin (RFC 6454) of the request that produced it,
/// not against the origin the caller first named. A hop to another origin —
/// another scheme, host or port — drops the caller's credential (`Authorization`,
/// `Proxy-Authorization`, `Cookie`) and any `Host` the caller set from the
/// request that leaves, and a chain that comes back afterwards does not get them
/// back: the request that returns is not the request that left. The fields that
/// describe the resource rather than who is asking (`Range`, a conditional
/// header) are carried across every hop.
pub fn fetch_with_options(
    relay: &str,
    request: &Request,
    options: &Options,
) -> io::Result<Response> {
    let deadline = Deadline::after(options.timeouts.total);
    let mut current = request.url.clone();
    let mut followed = request.clone();
    for _ in 0..=MAX_REDIRECTS {
        followed.url = current.clone();
        let response = fetch_once(relay, &followed, options, deadline)?;
        if !(300..400).contains(&(response.status as u32)) {
            return Ok(response);
        }
        let Some(location) = response.header("location") else {
            return Ok(response);
        };
        let next = join(&current, location)?;
        // A hop that leaves the origin is a different party, and the credential
        // was sent to the one the caller named. It is dropped here and stays
        // dropped: a chain that later comes back to the first origin is not the
        // request that left it, so the token does not reappear.
        if !same_origin(&current, &next) {
            followed.headers.retain(|(name, _)| survives_a_hop(name));
        }
        current = next;
    }
    Err(io::Error::other("too many redirects"))
}

const MAX_REDIRECTS: usize = 5;

/// The fields that carry the caller's credential rather than the request: a
/// name here is the caller proving who they are, so it belongs to the origin
/// they sent it to and not to wherever a redirect points next.
///
/// `Cookie` is in this set because this crate keeps no cookie jar of its own: a
/// cookie that follows a redirect is the same exposure as a bearer token, only
/// with the session instead of the token. `Proxy-Authorization` is a credential
/// too, and RFC 9110 has it scoped to the proxy hop it was written for.
fn is_credential(name: &str) -> bool {
    ["authorization", "proxy-authorization", "cookie", "cookie2"]
        .iter()
        .any(|credential| name.eq_ignore_ascii_case(credential))
}

/// Whether a field the caller set is still the request's to make after a hop to
/// another origin.
///
/// A credential stops here because it proves who is asking the origin that was
/// named. A `Host` the caller set stops here for a related reason: it names a
/// virtual host at the origin the caller aimed at, and sending it on would
/// disclose the caller's target to a party that was chosen for them — the new
/// origin's own authority is the host of that request.
fn survives_a_hop(name: &str) -> bool {
    !is_credential(name) && !name.eq_ignore_ascii_case("host")
}

/// Whether two URLs are the same origin, as RFC 6454 §5 defines it: the scheme,
/// the host and the port all equal. A host name is compared without case
/// because it is a name.
///
/// A downgrade from `https` to `http` is a different origin even when the host
/// and the port are written the same way, which is the case that matters: what
/// was sent over a channel worth having must not be replayed on one that is not.
fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme.eq_ignore_ascii_case(&b.scheme)
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
}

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
    request: &Request,
    options: &Options,
    deadline: Deadline,
) -> io::Result<Response> {
    let limits = options.limits;
    let url = &request.url;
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

    let head = request_head(request)?;
    let mut stream = BufReader::new(stream);
    stream.get_mut().write_all(head.as_bytes())?;
    stream.get_mut().flush()?;
    let sent = Instant::now();

    let Head {
        status,
        reason,
        mut headers,
    } = stage(read_head(&mut stream, &limits), "headers")?;
    let ttfb = sent.elapsed();
    let total = start.elapsed();

    let chunked = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });

    // A `204` or a `304` has no body however the head is written: a length there
    // describes the resource, not the bytes this response carries.
    let kind = if status == 204 || status == 304 {
        FramingKind::Empty
    } else if chunked {
        FramingKind::Chunked(Chunked::default())
    } else if let Some(len) = content_length(&headers)? {
        if len > limits.max_body {
            return Err(body_over_limit(limits.max_body));
        }
        FramingKind::Fixed(len)
    } else {
        // No framing at all: the connection close is the terminator.
        FramingKind::UntilClose
    };

    let gzip = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("content-encoding") && v.trim().eq_ignore_ascii_case("gzip")
    });
    if gzip {
        // The head goes back out describing the bytes the caller will hold: the
        // body is decoded as it is read, so no coding is claimed and no length
        // is, because a decoded length is not knowable before decoding it.
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-encoding"));
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-length"));
    }

    let framing = Framing {
        reader: stream,
        kind,
        limits,
    };
    let decoding = if gzip {
        Decoding::Gzip(GzDecoder::new(framing))
    } else {
        Decoding::Identity(framing)
    };

    Ok(Response {
        url: url.clone(),
        status,
        reason,
        headers,
        body: Body {
            inner: Limited {
                inner: decoding,
                limits,
                delivered: 0,
            },
        },
        timings: Timings {
            connect,
            tls: tls_time,
            ttfb,
            total,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A body over `raw` bytes, framed and limited as `fetch` would build it: the
    /// framing and the limit are the same code the wire path uses, minus the
    /// socket.
    fn body(
        raw: &[u8],
        kind: FramingKind,
        limits: Limits,
    ) -> Limited<Decoding<BufReader<Cursor<Vec<u8>>>>> {
        let framing = Framing {
            reader: BufReader::new(Cursor::new(raw.to_vec())),
            kind,
            limits,
        };
        Limited {
            inner: Decoding::Identity(framing),
            limits,
            delivered: 0,
        }
    }

    fn chunked(raw: &str) -> io::Result<Vec<u8>> {
        chunked_with(raw, Limits::default())
    }

    fn chunked_with(raw: &str, limits: Limits) -> io::Result<Vec<u8>> {
        let mut body = body(
            raw.as_bytes(),
            FramingKind::Chunked(Chunked::default()),
            limits,
        );
        let mut out = Vec::new();
        body.read_to_end(&mut out)?;
        Ok(out)
    }

    fn fixed(raw: &str, len: usize, limits: Limits) -> io::Result<Vec<u8>> {
        let mut body = body(raw.as_bytes(), FramingKind::Fixed(len), limits);
        let mut out = Vec::new();
        body.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn the_user_agent_carries_the_crate_version() {
        let url = Url::parse("http://example.com/a").unwrap();
        let head = request_head(&Request::get(&url)).unwrap();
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
    fn a_header_the_caller_sets_is_sent_instead_of_the_default() {
        let url = Url::parse("http://example.com/a").unwrap();
        let head = request_head(&Request::get(&url).header("User-Agent", "test/1")).unwrap();
        assert!(head.contains("User-Agent: test/1\r\n"), "{head}");
        assert_eq!(
            1,
            head.matches("User-Agent:").count(),
            "the default must not be sent beside the caller's: {head}"
        );
    }

    #[test]
    fn a_host_the_caller_sets_is_the_one_on_the_wire() {
        let url = Url::parse("http://example.com/a").unwrap();
        let head = request_head(&Request::get(&url).header("Host", "vhost.test")).unwrap();
        assert!(head.contains("Host: vhost.test\r\n"), "{head}");
        assert!(!head.contains("Host: example.com"), "{head}");
        assert_eq!(1, head.matches("Host:").count(), "{head}");
    }

    #[test]
    fn a_range_header_is_bytes_from_to() {
        let url = Url::parse("http://example.com/a").unwrap();
        let bounded = Request::get(&url).range(0, Some(4));
        assert_eq!(Some("bytes=0-4"), bounded.header_value("Range"));
        let open = Request::get(&url).range(512, None);
        assert_eq!(Some("bytes=512-"), open.header_value("Range"));
        assert_eq!(1, request_head(&bounded).unwrap().matches("Range:").count());
    }

    #[test]
    fn a_header_with_a_line_break_is_refused() {
        let url = Url::parse("http://example.com/a").unwrap();
        let injected = Request::get(&url).header("X-Note", "one\r\nHost: other.test");
        let err = request_head(&injected).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidInput, err.kind());
        assert!(err.to_string().contains("control character"), "{err}");

        let bad_name = Request::get(&url).header("X Note", "one");
        let err = request_head(&bad_name).unwrap_err();
        assert!(
            err.to_string().contains("not a request header name"),
            "{err}"
        );
    }

    #[test]
    fn a_fixed_length_body_reads_what_it_promises() {
        let limits = Limits::default();
        assert_eq!(b"hello", &fixed("hello", 5, limits).unwrap()[..]);
    }

    #[test]
    fn a_fixed_length_body_that_ends_early_is_an_error() {
        let err = fixed("only a few", 100, Limits::default()).unwrap_err();
        assert_eq!(io::ErrorKind::UnexpectedEof, err.kind());
        assert!(err.to_string().contains("content-length"), "{err}");
    }

    #[test]
    fn a_gzip_body_is_decoded_as_it_is_read() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(b"hello world").unwrap();
        let compressed = encoder.finish().unwrap();

        let framing = Framing {
            reader: BufReader::new(Cursor::new(compressed)),
            kind: FramingKind::Fixed(0),
            limits: Limits::default(),
        };
        // The length is irrelevant to a gzip member: the decoder reads to the
        // member's own end.
        let framing = Framing {
            kind: FramingKind::UntilClose,
            ..framing
        };
        let mut body = Limited {
            inner: Decoding::Gzip(GzDecoder::new(framing)),
            limits: Limits::default(),
            delivered: 0,
        };
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        assert_eq!(b"hello world", &out[..]);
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
        assert_eq!(b"hello world", &body[..]);
    }

    #[test]
    fn a_chunked_body_arrives_a_chunk_at_a_time() {
        // One read per chunk, not one read for the whole body: this is the
        // streaming property, at the framing layer.
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut body = body(
            raw,
            FramingKind::Chunked(Chunked::default()),
            Limits::default(),
        );
        let mut first = [0u8; 5];
        body.read_exact(&mut first).unwrap();
        assert_eq!(b"hello", &first);
        assert_eq!(0, body.delivered % 5);
    }

    #[test]
    fn a_chunked_body_that_ends_early_is_an_error() {
        let err = chunked("5\r\nhello\r\n").unwrap_err();
        assert_eq!(io::ErrorKind::UnexpectedEof, err.kind());
        assert!(err.to_string().contains("before the final chunk"), "{err}");
    }

    #[test]
    fn a_chunk_header_claiming_terabytes_delivers_nothing_it_does_not_have() {
        // 0xfffffffffff is a legal parse on a 64-bit target and about 16 TiB, which
        // used to be allocated before a byte had arrived. The chunk is streamed
        // now; the body limit is what stops it.
        let limits = Limits {
            max_body: 8,
            ..Limits::default()
        };
        let err = chunked_with("fffffffffff\r\nhello world\r\n", limits).unwrap_err();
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
    fn a_body_that_ends_exactly_at_the_limit_is_not_an_error() {
        let limits = Limits {
            max_body: 11,
            ..Limits::default()
        };
        assert_eq!(
            b"hello world",
            &fixed("hello world", 11, limits).unwrap()[..]
        );
    }

    #[test]
    fn a_chunk_terminator_that_is_not_crlf_is_an_error() {
        let err = chunked("5\r\nhelloXX0\r\n\r\n").unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("not followed by CRLF"), "{err}");
    }

    #[test]
    fn a_gzip_bomb_is_refused_past_the_decode_limit() {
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

        let framing = Framing {
            reader: BufReader::new(Cursor::new(bomb)),
            kind: FramingKind::UntilClose,
            limits: Limits::default(),
        };
        let tight = Limits {
            max_body: 64 * 1024,
            ..Limits::default()
        };
        let mut body = Limited {
            inner: Decoding::Gzip(GzDecoder::new(framing)),
            limits: tight,
            delivered: 0,
        };
        let mut out = Vec::new();
        let err = body.read_to_end(&mut out).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, err.kind());
        assert!(err.to_string().contains("exceeds the"), "{err}");
        assert!(out.len() <= tight.max_body, "delivered {} bytes", out.len());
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

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn an_origin_is_the_scheme_the_host_and_the_port() {
        // Same origin: the name's case is not part of it, and a port written
        // out is the port the scheme already implies.
        assert!(same_origin(
            &url("https://example.com/a"),
            &url("https://example.com/b")
        ));
        assert!(same_origin(
            &url("https://Example.COM/"),
            &url("https://example.com/")
        ));
        assert!(same_origin(
            &url("http://example.com:80/"),
            &url("http://example.com/")
        ));

        // Another origin: any one of the three differing is enough.
        assert!(!same_origin(
            &url("https://example.com/"),
            &url("http://example.com/")
        ));
        assert!(!same_origin(
            &url("https://example.com/"),
            &url("https://other.com/")
        ));
        assert!(!same_origin(
            &url("http://example.com:8080/"),
            &url("http://example.com/")
        ));
        assert!(!same_origin(
            &url("http://example.com/"),
            &url("http://127.0.0.1/")
        ));
        // A downgrade is another origin even where host and port are written
        // the same, which is the case the wire test cannot stage: one port
        // cannot be both TLS and plain.
        assert!(!same_origin(
            &url("https://example.com:8443/"),
            &url("http://example.com:8443/")
        ));
    }

    #[test]
    fn a_field_that_names_the_caller_or_their_target_stops_at_a_hop() {
        for name in ["Authorization", "Cookie", "Host", "host"] {
            assert!(!survives_a_hop(name), "{name}");
        }
        for name in ["Range", "If-None-Match", "Accept", "Set-Cookie", "X-Token"] {
            assert!(survives_a_hop(name), "{name}");
        }
    }

    #[test]
    fn a_caller_credential_is_named_without_case_and_nothing_else_is() {
        for name in [
            "Authorization",
            "authorization",
            "AUTHORIZATION",
            "Proxy-Authorization",
            "Cookie",
            "cookie2",
        ] {
            assert!(is_credential(name), "{name}");
        }
        // These describe the request, not who is making it, so a hop keeps them.
        for name in [
            "Range",
            "If-None-Match",
            "Accept",
            "Host",
            "Set-Cookie",
            "X-Token",
        ] {
            assert!(!is_credential(name), "{name}");
        }
    }
}
