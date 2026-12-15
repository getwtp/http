//! One HTTP/1.1 request over TLS, with streaming and honest framing.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

use crate::socket::{Conn, Sock};
use crate::tls;
use crate::url::Url;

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

fn stage<T>(r: io::Result<T>, name: &'static str) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
}

/// Follows redirects, up to `MAX_REDIRECTS`, and returns the final response.
pub fn fetch(relay: &str, url: &Url) -> io::Result<Response> {
    let mut current = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let response = fetch_once(relay, &current)?;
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

/// Resolves a `Location` header against the URL that produced it.
fn join(base: &Url, location: &str) -> io::Result<Url> {
    if location.contains("://") {
        return Url::parse(location).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
    if location.starts_with('/') {
        return Ok(Url {
            scheme: base.scheme.clone(),
            host: base.host.clone(),
            port: base.port,
            path: location.to_string(),
        });
    }
    let dir = match base.path.rfind('/') {
        Some(i) => &base.path[..=i],
        None => "/",
    };
    Ok(Url {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path: format!("{dir}{location}"),
    })
}

fn fetch_once(relay: &str, url: &Url) -> io::Result<Response> {
    let start = Instant::now();

    let conn = stage(Conn::open(relay), "connect")?;
    let connect = start.elapsed();

    let sock = stage(conn.open_stream(&url.host, url.port), "open stream")?;

    let tls_start = Instant::now();
    let stream = if url.scheme == "https" {
        Transport::Tls(Box::new(stage(tls::connect(sock, &url.host), "tls")?))
    } else {
        Transport::Plain(Box::new(sock))
    };
    let tls_time = tls_start.elapsed();

    let mut stream = BufReader::new(stream);
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: wayfarer/0.1\r\nAccept: */*\r\n\
         Accept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        url.path,
        url.authority()
    );
    stream.get_mut().write_all(request.as_bytes())?;
    stream.get_mut().flush()?;

    let Head {
        status,
        reason,
        headers,
    } = stage(read_head(&mut stream), "headers")?;
    let mut ttfb = None;

    let mut body = Vec::new();
    let chunked = headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    let length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok());

    if chunked {
        stage(
            read_chunked(&mut stream, &mut body, &mut ttfb, start),
            "chunked body",
        )?;
    } else if let Some(len) = length {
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
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&body[..])
            .read_to_end(&mut decoded)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        body = decoded;
    }

    Ok(Response {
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

struct Head {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

fn read_head<R: BufRead>(reader: &mut R) -> io::Result<Head> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.trim_end().splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad status line: {line:?}"),
        ));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad status code"))?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok(Head {
        status,
        reason,
        headers,
    })
}

fn read_chunked<R: BufRead>(
    reader: &mut R,
    body: &mut Vec<u8>,
    ttfb: &mut Option<Duration>,
    start: Instant,
) -> io::Result<()> {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let size_text = line.trim().split(';').next().unwrap_or("0");
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            // Trailer section, ends with a blank line.
            loop {
                let mut trailer = String::new();
                if reader.read_line(&mut trailer)? == 0 || trailer.trim_end().is_empty() {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk)?;
        ttfb.get_or_insert_with(|| start.elapsed());
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_status_and_headers() {
        let raw = "HTTP/1.1 302 Found\r\nlocation: /next\r\ncontent-length: 0\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw));
        let head = read_head(&mut reader).unwrap();
        assert_eq!(head.status, 302);
        assert_eq!(head.reason, "Found");
        assert_eq!(head.headers.len(), 2);
        assert_eq!(head.headers[0].0, "location");
    }

    #[test]
    fn decodes_chunked_with_trailers() {
        let raw = "5\r\nhello\r\n6\r\n world\r\n0\r\nx-trace: 1\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw));
        let mut body = Vec::new();
        let mut ttfb = None;
        read_chunked(&mut reader, &mut body, &mut ttfb, Instant::now()).unwrap();
        assert_eq!(body, b"hello world");
        assert!(ttfb.is_some());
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
    fn rejects_a_bad_status_line() {
        let raw = "not http\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw));
        assert!(read_head(&mut reader).is_err());
    }
}
