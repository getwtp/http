# wayfarer-http

HTTP/1.1 and TLS over WTP: the HTTP/HTTPS layer of a [Wayfarer](https://github.com/getwtp/wayfarer)
proxy, as a library and a command.

```sh
cargo test                        # unit tests, and three end-to-end runs against a real relay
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

## Consuming it

As a library: `wayfarer_http::{fetch, Url}`. As a command: `wayfarer fetch <url>`
— the binary keeps the product's name, the crate is named for what it is.
