# AGENTS.md

Instructions for anyone working in this repository.

## What this is

`wayfarer-http` is the HTTP/HTTPS layer of a Wayfarer proxy: HTTP/1.1 on top of a
WTP stream, plus the TLS channel for `https://` targets on the native path. It
knows nothing about service workers, page rewriting or the proxy's UI.

## Commands

```sh
cargo test                    # 32 unit, 4 command, 11 end-to-end
cargo clippy --all-targets    # must be clean; clippy::all is denied
cargo fmt --check
```

The end-to-end tests spawn the real Node relay from
[getwtp/wayfarer](https://github.com/getwtp/wayfarer). Set `WTP_RELAY_DIR` to that
repository's `relay/` directory; without it the tests look for `../relay` and
then `../wayfarer/relay`.

## Rules

1. **The relay never learns HTTP and this crate never learns pages.** It is one
   request and one response; a body is bytes.
2. **Streaming is the default.** A response must not be buffered to be read: a
   truncated body is an error, and the first byte arrives before the last.
3. **Tests are part of the change**, named for the behaviour. Anything that
   touches framing, chunking or redirects gets an end-to-end case.
4. **No new dependency on the data path without a reason** in the commit.
5. **Commits**: imperative subject under ~70 characters, body explains why,
   always pushed.
