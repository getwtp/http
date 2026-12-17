# AGENTS.md

Instructions for anyone working in this repository.

## What this is

`wayfarer-http` is the HTTP/HTTPS layer of a Wayfarer proxy: HTTP/1.1 on top of a
WTP stream, plus the TLS channel for `https://` targets on the native path. It
knows nothing about service workers, page rewriting or the proxy's UI.

## Commands

```sh
cargo test                    # 50 unit, 8 command, 6 carrier, 28 end-to-end
cargo clippy --all-targets    # must be clean; clippy::all is denied
cargo fmt --check
```

The end-to-end tests spawn the real Node relay from
[getwtp/wayfarer](https://github.com/getwtp/wayfarer). Set `WTP_RELAY_DIR` to that
repository's `relay/` directory (it needs `npm ci` once); without it the tests
look for `../relay` and then `../wayfarer/relay`.

## Rules

1. **The relay never learns HTTP and this crate never learns pages.** It is one
   request and one response; a body is bytes.
2. **Streaming is the default.** A response must not be buffered to be read: the
   body is a `Body` that decodes chunking and gzip as it is read, a truncated
   body is an error on the read that finds it, and the first byte arrives before
   the last. Nothing may collect a body to make a signature or a summary simpler.
3. **One request is one `Request`.** The URL and the fields are data, not a stack
   of flags: a capability this crate claims (`Range`, a conditional request) is a
   field on `Request` and a test on the wire, not a fixed string in the head
   builder.
4. **Tests are part of the change**, named for the behaviour. Anything that
   touches framing, chunking or redirects gets an end-to-end case, and a
   streaming claim gets a case that measures it.
5. **No new dependency on the data path without a reason** in the commit.
6. **Commits**: imperative subject under ~70 characters, body explains why,
   always pushed.
