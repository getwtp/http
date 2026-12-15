# Changelog

## Unreleased

- A chunked body that ends before the final chunk is an error, matching the
  `Content-Length` case, and a chunk whose data is not followed by CRLF is
  rejected. An unparseable or conflicting `Content-Length` is rejected too,
  instead of silently downgrading the response to read-until-close.
- Every size from the wire is bounded by a new `Limits` (64 MiB body, 64 KiB
  head, 256 headers, and the same cap on a decompressed gzip body), so a huge
  chunk size is an `io::Error` instead of an allocation abort. `fetch_with`
  takes limits per call, and `wayfarer fetch --max-body` sets the body cap.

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
