//! Just enough URL parsing for fetching: scheme, host, port, path.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(input: &str) -> Result<Self, String> {
        let (scheme, rest) = input
            .split_once("://")
            .ok_or_else(|| format!("not a URL: {input}"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported scheme: {scheme}"));
        }

        let default_port = if scheme == "https" { 443 } else { 80 };
        // A fragment names a place in a document, not on the wire, so it is
        // dropped before anything else: `#top` is not part of the target.
        let rest = match rest.split_once('#') {
            Some((before, _)) => before,
            None => rest,
        };
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split];
        let (path, query) = split_query(&rest[split..]);
        let path = if path.is_empty() { "/" } else { path };
        // A request target is origin-form: it starts with a path, so a query on
        // a bare authority is `/?q` and never `?q`, which no server accepts.
        let path = match query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_string(),
        };

        // Credentials are not part of the host. A link or a redirect may carry
        // `user:pw@`, and handing that to the relay asks it to dial a name that
        // cannot resolve, which fails as a dial error rather than as the URL
        // error it is. Nothing here sends `Authorization`, so the userinfo is
        // dropped rather than turned into a header.
        let host_port = match authority.rsplit_once('@') {
            Some((_, after)) => after,
            None => authority,
        };
        let (host, port) = if let Some(literal) = host_port.strip_prefix('[') {
            let (inside, after) = literal
                .split_once(']')
                .ok_or_else(|| format!("unterminated IPv6 literal: {host_port}"))?;
            let port = match after {
                "" => default_port,
                rest => parse_port(
                    rest.strip_prefix(':')
                        .ok_or_else(|| format!("bad authority: {host_port}"))?,
                )?,
            };
            // A bracket is syntax around the literal: the dial and the TLS
            // server name both take the address itself.
            (inside.to_string(), port)
        } else if host_port.matches(':').count() > 1 {
            return Err(format!("IPv6 literals need brackets: {host_port}"));
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), parse_port(p)?),
                None => (host_port.to_string(), default_port),
            }
        };
        if host.is_empty() {
            return Err("empty host".to_string());
        }

        Ok(Self {
            scheme,
            host,
            port,
            path: if path.is_empty() {
                "/".to_string()
            } else {
                path
            },
        })
    }

    /// The authority as it goes on the wire: an IPv6 literal keeps the brackets
    /// the host field does not carry.
    pub fn authority(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.authority(), self.path)
    }
}

/// A port is decimal and nothing else: `host:abc` is a mistake to report, not a
/// host name with a colon in it.
fn parse_port(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .map_err(|_| format!("bad port: {text:?}"))
}

/// Splits an origin-form target into its path and query, keeping a query that is
/// present but empty (`/a?`).
fn split_query(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_with_default_port() {
        let u = Url::parse("https://example.com/a?b=1").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/a?b=1");
    }

    #[test]
    fn parses_explicit_port_and_bare_host() {
        let u = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/");
        assert_eq!(u.authority(), "127.0.0.1:8080");
    }

    #[test]
    fn drops_a_fragment_and_keeps_the_query() {
        assert_eq!(
            Url::parse("https://example.com/a?b=1#c").unwrap().path,
            "/a?b=1"
        );
        assert_eq!(Url::parse("https://example.com/#top").unwrap().path, "/");
        assert_eq!(Url::parse("https://example.com#top").unwrap().path, "/");
        assert_eq!(Url::parse("https://example.com?x=1").unwrap().path, "/?x=1");
    }

    #[test]
    fn a_request_target_always_begins_with_a_path() {
        // The request line carries `path` as its target, so each of these has to
        // be origin-form: no fragment, and never a bare `?query`.
        for (url, target) in [
            ("https://example.com/a?b=1#c", "/a?b=1"),
            ("https://example.com/#frag", "/"),
            ("https://example.com#x", "/"),
            ("http://example.com?q=1", "/?q=1"),
            ("http://example.com", "/"),
            ("http://example.com/a?", "/a?"),
        ] {
            assert_eq!(Url::parse(url).unwrap().path, target, "{url}");
        }
    }

    #[test]
    fn drops_userinfo_before_the_host() {
        let u = Url::parse("https://user:pw@example.com/x").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/x");
        assert_eq!(u.authority(), "example.com");
    }

    #[test]
    fn an_ipv6_literal_loses_its_brackets_for_the_dial_and_keeps_them_on_the_wire() {
        let u = Url::parse("http://[::1]:8080/").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8080);
        assert_eq!(u.authority(), "[::1]:8080");
        assert_eq!(u.to_string(), "http://[::1]:8080/");

        let v = Url::parse("https://[2001:db8::1]/a?b").unwrap();
        assert_eq!(v.host, "2001:db8::1");
        assert_eq!(v.port, 443);
        assert_eq!(v.authority(), "[2001:db8::1]");
        assert_eq!(v.path, "/a?b");
    }

    #[test]
    fn refuses_an_authority_it_cannot_dial() {
        assert!(Url::parse("http://::1/").is_err(), "unbracketed literal");
        assert!(Url::parse("http://[::1/").is_err(), "unterminated literal");
        assert!(Url::parse("http://example.com:notaport/").is_err());
        assert!(Url::parse("http://example.com:/").is_err());
    }

    #[test]
    fn rejects_other_schemes() {
        assert!(Url::parse("ftp://example.com").is_err());
        assert!(Url::parse("example.com").is_err());
    }
}
