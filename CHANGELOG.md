# Changelog

## Unreleased

- A redirect that leaves the origin no longer carries the caller's credential
  with it. A hop to another origin -- another scheme, host or port, as RFC 6454
  defines it -- drops `Authorization`, `Proxy-Authorization` and `Cookie` from
  the request that follows, and a chain that comes back to the first origin
  does not get them back: the request that returns is not the request that
  left. `Range` and the conditional headers describe the resource rather than
  the caller, and still cross. No public API changes.
- **Security:** the WebSocket carrier now refuses a message above
  `carrier::MAX_MESSAGE` (2 MiB: `wtp`'s 64 KiB frame limit times the 32 frames
  one message may coalesce) from the frame header alone, before its payload is
  read, in both directions. A relay that declared a gibibyte used to hold the
  client's buffer until the read deadline — 28 MiB resident and a 1.5 s wait in
  this crate's own test — and is now refused with `InvalidData` naming the
  ceiling in 15 µs with 216 KiB held (getwtp/http#27).
- `wtp` moves from `v1.3.0` to `v1.7.0`, the wire core the rest of the
  organisation pins. One thing is observable, and only on the wire:
  `Config::default()` in `v1.7.0` offers version 2 in `HELLO` (with v1-encoded
  capabilities, byte-identical to the pinned `caps-v1-downgrade` vector) where
  `v1.3.0` offered version 1, so a v1 relay answers v1 exactly as before and a
  v2 relay now negotiates v2. Nothing above the stream changes � the same
  `CONNECT`, the same frames, the same `Sock` � and the whole suite passes
  unchanged, including the end-to-end runs against the v1 reference relay.
  Datagrams, session and stream resume, and `ConnectOpts::parent` are reachable
  in `v1.7.0` and none is used here; the end-of-stream fix in `v1.5.1` does not
  reach this crate, which reads unconditionally. A dependency pin is not an API
  change, so the crate stays at 2.0.0.

## 2.0.0 — 2026-12-16

A major release because the public API was too narrow to be a library: there was
no body to stream and no request to shape. Both breaks ship together because they
are the same defect, and nothing in the organisation consumes `wayfarer-http` as
a library yet, so breaking once now is free and breaking twice would leave a
release that streams but cannot ask for a range.

- **Breaking:** `Response.body` is a `Body`, not a `Vec<u8>`. `Body` implements
  `Read` and decodes chunk framing and a `gzip` content coding lazily, so a fetch
  returns as soon as the response head does and the caller reads the body as it
  arrives. Migration: `let mut body = Vec::new(); response.body.read_to_end(&mut
  body)?;` replaces `response.body`, and a truncated body is now an error from
  that read instead of from `fetch` — either way it is an error, never a short
  body.
- **Breaking:** `fetch`, `fetch_with` and `fetch_with_options` take a `&Request`
  instead of a `&Url`, and the command's status line and headers moved from
  stdout to stderr. Migration: `Request::get(&url)` is the old call, `.header`
  and `.range` are the new capability, and a script that parsed the summary from
  stdout now reads stderr — which is what makes `--body` pipeable.
- **Streaming has a test that measures it.** An origin writes half a body, waits
  600 ms and writes the rest; the client asserts the first five bytes arrived in
  under 500 ms and the last ones only after the origin's pause, from real
  timings. A second case runs the command with `--body` and reads its stdout
  while the origin is still writing, which is the property `docs/v1-scope.md`
  gates `wayfarer fetch` on and that nothing tested before.
- `Request` carries the fields to send, and a field the caller sets replaces the
  default of that name instead of repeating it: `Host`, `User-Agent`, `Accept`,
  `Accept-Encoding` and `Connection` are all overridable, and
  `Request::range(from, to)` sets `Range: bytes=from-to` (`bytes=from-` without a
  `to`). A name that is not a token, or a value carrying a line break, is
  `InvalidInput` when the request is built, so a caller cannot write a second
  request into this one. Redirects carry the fields to every hop.
- `wayfarer fetch` grows `--header "name: value"` and `--range <spec>` (accepting
  `0-1023`, `512-`, `-256`, or a whole `bytes=...`), and `--body` streams to
  stdout as bytes arrive instead of writing a finished body. Stdout carries the
  body and nothing else; the status line, the headers and the timings go to
  stderr, a failed fetch writes nothing to stdout, and a body that fails halfway
  exits non-zero after saying so on stderr.
- A `Transfer-Encoding` field value is matched case-insensitively, so
  `Chunked` is decoded rather than handed to the caller as the body's own framing.
- A chunk header claiming sixteen terabytes no longer sizes an allocation: the
  chunk is streamed and the body limit stops it. The `max_body` limit is charged
  as the caller reads, so a body that is never read is never paid for, a body
  that ends exactly at the limit is an end rather than an error, and a gzip bomb
  is refused after decoding rather than before the read.
- `204` and `304` responses carry no body however their head is written: a
  `content-length` there describes the resource, not the bytes the response
  carries, and reading it used to wait for bytes that never come.
- A `gzip` body comes back with a head that describes it: `content-encoding` is
  removed and `content-length` is now removed too, because a decoded length is
  not knowable before the body is decoded. `1.2.0` rewrote the length to the
  decoded one, which it could do only by buffering the whole body.
- `Response.timings` stops at the head, where the crate's work now stops:
  `connect`, `tls`, `ttfb` (request sent to head) and `total` (the whole fetch to
  the head, redirects included). Body time is the caller's, and the caller is the
  one measuring it.
- Every end-to-end case that asserted a body reads it through `Read`, and the two
  truncation cases assert the error on the read — the error story is unchanged,
  only where it surfaces. `wtp` stays pinned at `v1.3.0`; nothing in this release
  needs a newer wire core.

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
