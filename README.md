# wayfarer-http

HTTP/1.1 and TLS over WTP: the HTTP/HTTPS layer of a [Wayfarer](https://github.com/getwtp/wayfarer)
proxy, as a library and a command.

```sh
cargo test                        # 47 unit tests, 8 command, 6 carrier, and 23 end-to-end runs against a real relay
cargo clippy --all-targets        # must be clean; clippy::all is denied
cargo run -- fetch https://example.com/
cargo run -- fetch https://example.com/big.bin --range 0-1023 --body > first-kib
```

## What it owns

One request to one response, on top of a WTP stream: the request head and the
fields in it, the response head, chunked and length-delimited bodies, `Range` and
streaming, and the TLS channel when the target is `https://` (through `rustls` on
the native path; the browser gets TLS from [getwtp/wtls](https://github.com/getwtp/wtls)
inside the worker).

It does not parse pages, rewrite bodies or speak to a browser. It is what a host
uses once the transport has handed it a stream.

## A request you can shape

`Request` is where a fetch starts: a URL and the fields to send with it.

```rust
use wayfarer_http::{fetch, Request, Url};

let url = Url::parse("https://example.com/big.bin")?;
let request = Request::get(&url)
    .range(0, Some(1023))
    .header("If-None-Match", "\"abc123\"");
let response = fetch("127.0.0.1:8081", &request)?;
```

A field you set is sent as written instead of the default this crate would have
added, so `Host`, `Accept-Encoding` and `User-Agent` are all yours to replace;
`Request::range` sets `Range: bytes=from-to`, or `bytes=from-` without a `to`.
This crate sends one `GET` per fetch and nothing else.

A name that is not a token, or a value carrying a line break, is refused when the
request is built for the wire (`io::ErrorKind::InvalidInput`): a header field is
one line, and a caller must not be able to write a second request into this one.

Redirects carry the fields to each hop; a `Host` you set is sent on every hop, so
leave it out unless you mean it.

## A body you can read

The body is not a buffer. `Response.body` is a `Body`, which implements `Read`, so
the first byte of a response is readable while the origin is still writing the
last one:

```rust
use std::io::Read;

let mut response = fetch("127.0.0.1:8081", &request)?;
let mut buf = [0u8; 16 * 1024];
loop {
    let n = response.body.read(&mut buf)?;
    if n == 0 {
        break;
    }
    handle(&buf[..n]);
}
```

Chunk framing and a `gzip` content coding are decoded as the bytes arrive,
lazily: nothing is expanded, and no part of the body is held, before the caller
reads it. A `gzip` body comes back with a head that describes it — no
`content-encoding`, and no `content-length`, because a decoded length is not
knowable before the body is decoded.

Two failures stay errors, because a short body must never look complete:

- a body that ends before its `Content-Length` or before the final chunk is
  `UnexpectedEof` on the read that needed the missing bytes;
- a body past `Limits::max_body` is `InvalidData` on the read that would go past
  it, and a gzip bomb is stopped the same way, after decoding.

`204` and `304` responses carry no body however their head is written: a length
there describes the resource, not the bytes the response carries.

## The command

`wayfarer fetch <url>` is the same client with the product's name on it. Stdout
carries the body and nothing else, so a body can be piped; the status line, the
headers and the timings go to stderr.

```sh
wayfarer fetch https://example.com/                  # head to stderr, no body
wayfarer fetch https://example.com/ --body           # body streamed to stdout
wayfarer fetch https://example.com/big.bin \
    --range 0-1023 --body > first-kib               # 206, first kibibyte
wayfarer fetch https://example.com/ --header "If-None-Match: \"abc\"" --body
wayfarer fetch https://example.com/ --out page.html # body streamed to a file
```

`--body` writes bytes as they arrive rather than a finished body, so it is
scriptable. A fetch that fails writes nothing that could be mistaken for a body;
a body that fails halfway through has already written a prefix, which is why a
streaming client reports it on stderr and exits non-zero instead of pretending
the prefix was the whole body.

## Limits

Every size in a response comes from a peer that may be hostile or broken, so
each one is checked before it reaches an allocation. `fetch` uses
[`Limits::default()`]:

| Limit | Default | Refuses |
| --- | --- | --- |
| `max_body` | 64 MiB | a declared length, a stream, or a decompressed gzip body past it |
| `max_head` | 64 KiB | a status line, headers or chunked trailer past it |
| `max_headers` | 256 | more header fields than that |

One bound sits below HTTP, on the transport that carries it: a WebSocket message
is at most `carrier::MAX_MESSAGE`, 2 MiB — `wtp`'s 64 KiB frame limit times the
32 frames one message may coalesce — and the carrier holds both directions to it.
A relay that declares a longer message is refused from the frame header alone, as
`InvalidData` naming the ceiling, so the length it declared never becomes a
buffer the client holds. The WTP codec still checks every frame against the
`max_frame` the session negotiated; this ceiling is the transport's own bound on
how many bytes may be here at all.

A frame that ends before its length or before the final chunk is an error, never
a short body. A chunk header claiming sixteen terabytes allocates nothing: the
chunk is streamed, and the body limit is what stops it. To fetch something
bigger, say so per call:

```rust
use wayfarer_http::{fetch_with, Limits, Request};

let two_gib = Limits { max_body: 2 << 30, ..Limits::default() };
let request = Request::get(&url);
let response = fetch_with("127.0.0.1:8081", &request, two_gib)?;
```

## Deadlines

A relay that accepts the connection and then stops forwarding is a deadline, not
a wait: `fetch` uses [`Timeouts::default()`] and a stall is an
`io::ErrorKind::TimedOut` error rather than a hang.

| Timeout | Default | Bounds |
| --- | --- | --- |
| `connect` | 10 s | TCP connect to the relay, the WebSocket upgrade and the WTP handshake |
| `tls` | 15 s | silence while the TLS handshake runs |
| `read` | 30 s | silence once the request is on the wire |
| `total` | 300 s | the whole fetch to the response head, redirects included |

All but `total` are idle deadlines, so a transfer that keeps arriving is never
cut off; `total` stops at the response head, and the body is then read by the
caller under the `read` deadline of the socket it arrived on. `Response.timings`
follows the same rule: `connect`, `tls`, `ttfb` and `total` all stop at the head.
To wait longer, say so per call:

```rust
use std::time::Duration;
use wayfarer_http::{fetch_with_options, Options, Request, Timeouts};

let patient = Options {
    timeouts: Timeouts { read: Duration::from_secs(120), ..Timeouts::default() },
    ..Options::default()
};
let request = Request::get(&url);
let response = fetch_with_options("127.0.0.1:8081", &request, &patient)?;
```

## Consuming it

`Options.roots` adds DER-encoded trust anchors to the webpki set, for a private
CA rather than a public one. Nothing else about TLS is configurable yet: the
handshake is made for the URL's host and a certificate that does not chain to a
trusted root fails at the `tls` stage.

As a library: `wayfarer_http::{fetch, fetch_with, fetch_with_options, Body,
Limits, Options, Request, Response, Timings, Url}`. As a command: `wayfarer
fetch <url>` — the binary keeps the product's name, the crate is named for what
it is. `wayfarer fetch --max-body <bytes>` raises the body cap, `--timeout <secs>`
sets the whole-fetch deadline, `--header "name: value"` sends a field, `--range
<spec>` asks for bytes, and `--body` or `--out <path>` says where the body goes.

## The wire is elsewhere

`wtp` is [getwtp/translator](https://github.com/getwtp/translator), pinned by tag
in `Cargo.toml`. The reference relay is
[getwtp/wayfarer](https://github.com/getwtp/wayfarer)'s `relay/`, which is why the
end-to-end tests need a checkout of it: point `WTP_RELAY_DIR` at that `relay/`
directory, or let the tests find the sibling checkout the CI job makes.
