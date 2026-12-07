# Fuzzing

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the input-parsing code paths. They need a nightly
toolchain:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run proxy_path -- -max_total_time=60
```

| Target | Code under test | Invariant |
|---|---|---|
| `proxy_path` | `RouteTable::resolve` | The final URL keeps the upstream origin, stays under its base path and has no dot segment or encoded separator. |
| `return_to` | `validate_return_to` | An accepted value is same-origin and resolves under an allowed prefix. |
| `id_token` | `IdTokenValidator::validate`, `validate_logout_token` | No panic; unsigned or forged tokens are rejected. |
| `cookie_session` | `read_cookie`, `CookieSessionStore::load` (chunk reassembly) | A tampered cookie never loads a session other than the original one. |
| `forwarded_for` | `resolve_client_ip` | `X-Forwarded-For` is only read from trusted peers, and the result comes from the header or the peer. |
| `authorization_response` | `AuthorizationResponse::from_query` | No panic. |

`corpus/<target>` holds the seed corpus, taken from the security tests. The `Fuzz` workflow builds every target on
pull requests and runs each one for a bounded time every week. Add any crashing input found to the corpus and to a
regression test.
