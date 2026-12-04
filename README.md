# selfchat-proto

The selfchat protocol, shared by the app and every selfchat server:
identity and device keys, recovery words, envelopes and padding, the
signed event log, records, friend links and codes, pairing, and the
mailbox server's request and response types. Like all of selfchat, it's
free and open source.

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

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md):
how we pick up work, branch, write and release. Found a security problem?
Please don't open an issue: report it privately from the
[Security tab](https://github.com/selfchat/proto/security).

## selfchat's repositories

| Repository | What's in it |
| --- | --- |
| [client](https://github.com/selfchat/client) | The app, for Windows, macOS and Linux |
| [proto](https://github.com/selfchat/proto) | The protocol, shared by the app and every server (you are here) |
| [mailbox-server](https://github.com/selfchat/mailbox-server) | The mailbox server, which holds your messages while you're offline, and the push relay |
| [community-server](https://github.com/selfchat/community-server) | The community server |
| [gif-relay](https://github.com/selfchat/gif-relay) | The GIF relay |
| [website](https://github.com/selfchat/website) | The landing page and guides |
| [client-releases](https://github.com/selfchat/client-releases), [mailbox-server-releases](https://github.com/selfchat/mailbox-server-releases), [community-server-releases](https://github.com/selfchat/community-server-releases) | Downloads, built from the source by GitHub Actions |

## Licence

selfchat-proto is free software under the [GNU Affero General Public
License v3.0 or later](LICENSE).
