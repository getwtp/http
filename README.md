# wayfarer-http

HTTP/1.1 and TLS over WTP: the HTTP/HTTPS layer of a [Wayfarer](https://github.com/getwtp/wayfarer)
proxy, as a library and a command.

```sh
cargo test                        # 32 unit tests, 4 command, and 11 end-to-end runs against a real relay
cargo clippy --all-targets        # must be clean; clippy::all is denied
cargo run -- fetch https://example.com/
```

## What it owns

One request to one response, on top of a WTP stream: the request head, the
response head, chunked and length-delimited bodies, `Range` and streaming, and
the TLS channel when the target is `https://` (through `rustls` on the native
path; the browser gets TLS from [getwtp/wtls](https://github.com/getwtp/wtls)
inside the worker).

It does not parse pages, rewrite bodies or speak to a browser. It is what a host
uses once the transport has handed it a stream.

## The wire is elsewhere

`wtp` is [getwtp/translator](https://github.com/getwtp/translator), pinned by tag
in `Cargo.toml`. The reference relay is
[getwtp/wayfarer](https://github.com/getwtp/wayfarer)'s `relay/`, which is why the
end-to-end tests need a checkout of it: point `WTP_RELAY_DIR` at that `relay/`
directory, or let the tests find the sibling checkout the CI job makes.

## Limits

Every size in a response comes from a peer that may be hostile or broken, so
each one is checked before it reaches an allocation. `fetch` uses
[`Limits::default()`]:

| Limit | Default | Refuses |
| --- | --- | --- |
| `max_body` | 64 MiB | a declared length, a chunk, a stream, or a decompressed gzip body past it |
| `max_head` | 64 KiB | a status line, headers or chunked trailer past it |
| `max_headers` | 256 | more header fields than that |

A frame that ends before its length or before the final chunk is an error, never
a short body. To fetch something bigger, say so per call:

```rust
use wayfarer_http::{fetch_with, Limits};

let two_gib = Limits { max_body: 2 << 30, ..Limits::default() };
let response = fetch_with("127.0.0.1:8081", &url, two_gib)?;
```

## Consuming it

As a library: `wayfarer_http::{fetch, fetch_with, Limits, Url}`. As a command:
`wayfarer fetch <url>` — the binary keeps the product's name, the crate is named
for what it is. `wayfarer fetch --max-body <bytes>` raises the body cap.
