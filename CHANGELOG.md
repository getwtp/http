# Changelog

## 1.2.0 — 2026-12-15

A minor release because there is new public API: `Limits`, `Options` carrying
`Timeouts`, `fetch_with_options`, `Options::roots` and `Response.url`. The rest
is the HTTP/1.1 layer refusing what it cannot represent honestly — a truncated
chunked body, a conflicting `Content-Length`, an interim response taken for the
answer, a head that claims a body the caller does not hold — and a TLS path that
is now exercised end to end, which nothing did before.

- The request target is always origin-form: `Url::parse` splits the authority,
  path and query explicitly and drops the fragment before either is chosen, so
  `https://example.com/#frag` requests `/` instead of `/#frag`, a fragment
  directly after the authority is not a path, and a query on a bare authority
  is `/?q` rather than `?q`. An end-to-end case asserts the request line the
  origin receives.
- `Url::parse` drops userinfo before choosing the host, and recognises an IPv6
  literal by its brackets: `https://user:pw@example.com/x` dials `example.com`
  instead of `user:pw@example.com`, and `http://[::1]:8080/` dials `::1`, so an
  IPv6 target now reaches the TLS layer as an IP address instead of a bracketed
  name `ServerName` refuses. The host keeps no brackets; the `Host` header and
  `Display` put them back. A port that is not decimal, and an unbracketed IPv6
  literal, are errors rather than part of the host name.
- The request head is built by one function and announces
  `User-Agent: wayfarer/<crate version>`, taken from `CARGO_PKG_VERSION`, so the
  string follows the release instead of saying `0.1`.
- Every stage of a fetch has a deadline. `Timeouts` bounds the connect (TCP,
  WebSocket upgrade and WTP handshake, 10 s), the TLS handshake (15 s of
  silence), silence once the request is on the wire (30 s) and the whole fetch
  across redirects (300 s); each is applied as a socket read and write timeout
  cut down to what the whole-fetch deadline has left, and the exhausted credit
  loop in `Sock::write` waits on that deadline instead of spinning. A relay
  that accepts and stops forwarding is now `io::ErrorKind::TimedOut` rather than
  a hang. `Options` carries the timeouts beside the `Limits`, `fetch` and
  `fetch_with` keep their signatures, `fetch_with_options` takes the policy per
  call, and `wayfarer fetch --timeout <secs>` sets the whole-fetch budget.
- The TLS path is exercised end to end, which nothing did before: a case serves
  https from a certificate minted at test time, adds its root through the new
  `Options::roots`, and asserts the body and a non-zero `timings.tls`; two more
  cases assert that an untrusted root, and a certificate for another name,
  fail at the `tls` stage rather than succeeding quietly. `rcgen` and the server
  half of `rustls` are test-only dependencies, both on `ring` like the client.
- `wayfarer fetch` rejects an option it does not know and a second URL
  instead of taking either as the URL, `--help` exits 0, and the summary line
  prints the URL the body came from after redirects. `Response` carries that
  URL as `url`, and `Url` implements `Display`.
- A `Location` header is resolved as RFC 3986 §5.3 resolves one: a
  protocol-relative `//host/path` keeps the scheme and takes the new host, a
  fragment-only or empty reference is the same resource, a query-only reference
  keeps the path, a relative path drops the base query, and `.`/`..` segments
  are removed before the request. A URL argument's fragment is dropped rather
  than requested as a path.
- An interim `1xx` response (`100 Continue`, `103 Early Hints`) is skipped and
  the final head is returned, instead of the interim one being taken as the
  answer with the real response left unread. Interim heads share the head
  budget; `101 Switching Protocols` is returned as final.
- A gzip body is returned with a head that describes it: `content-encoding`
  is removed and a declared `content-length` is corrected to the decoded
  length, so the head no longer claims the caller holds a compressed body.
- The response head is read as bytes and field values are decoded lossily, so a
  value carrying `obs-text` (0x80–0xFF) no longer fails the whole fetch. A
  folded (obs-fold) header line is unfolded into the field above it, with the
  fold becoming a single space, instead of being dropped; a line that is neither
  a field nor a continuation is now an error rather than silently skipped.
- A chunked body that ends before the final chunk is an error, matching the
  `Content-Length` case, and a chunk whose data is not followed by CRLF is
  rejected. An unparseable or conflicting `Content-Length` is rejected too,
  instead of silently downgrading the response to read-until-close.
- Every size from the wire is bounded by a new `Limits` (64 MiB body, 64 KiB
  head, 256 headers, and the same cap on a decompressed gzip body), so a huge
  chunk size is an `io::Error` instead of an allocation abort. `fetch_with`
  takes limits per call, and `wayfarer fetch --max-body` sets the body cap.
- `wtp` is pinned at `v1.3.0`, the translator release that adds
  `waf_peer_error` and `waf_pending_output_len`. Nothing in this crate calls
  either yet; the pin moves so that the layer is tested against the wire core
  the rest of the organisation pins.

## 1.1.0 — 2026-12-15

The crate's first release as its own repository, extracted from
[wayfarer](https://github.com/getwtp/wayfarer) with its history. Behaviour is
unchanged; the name is.

- Package renamed `wayfarer` → `wayfarer-http`. The binary keeps the product's
  name: `wayfarer fetch <url>`.
- `wtp` is pinned by tag to [getwtp/translator](https://github.com/getwtp/translator)
  instead of a path in the product tree.
- The end-to-end tests find the reference relay through `WTP_RELAY_DIR`, or the
  sibling checkout of the contract repository that CI makes.
