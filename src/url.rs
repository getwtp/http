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

        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                let port = p.parse().map_err(|_| format!("bad port: {p}"))?;
                (h.to_string(), port)
            }
            _ => (authority.to_string(), default_port),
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

    pub fn authority(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.authority(), self.path)
    }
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
    fn rejects_other_schemes() {
        assert!(Url::parse("ftp://example.com").is_err());
        assert!(Url::parse("example.com").is_err());
    }
}
