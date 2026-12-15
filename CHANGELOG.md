# Changelog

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
