# selfchat-proto

The selfchat protocol, shared by the app and every selfchat server:
identity and device keys, recovery words, envelopes and padding, the
signed event log, records, friend links and codes, pairing, and the
mailbox server's request and response types.

- `crates/selfchat-proto`: the Rust crate. Repositories use it by tag:
  `selfchat-proto = { git = "https://github.com/selfchat/proto", tag = "v0.26.0" }`.
- `packages/server-api`: the API types as TypeScript, generated from the
  crate and published as `@selfchat/server-api` for each tag.

How to change it, and the order the other repositories follow, is in
[CONTRIBUTING.md](CONTRIBUTING.md#protocol-changes).

```sh
cargo test --workspace
cargo run -p selfchat-proto --features specta --bin export-api-types
```

Licensed under the [AGPL-3.0-or-later](LICENSE).
