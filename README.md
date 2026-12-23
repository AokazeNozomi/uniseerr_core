# uniseerr_core

Shared pure-Dart foundation workspace powering **UniSeerr**, **Inkarr**, and **Phonarr**.

## Packages

- **`packages/uniseerr_foundation`** — DNS-pinned SSRF-safe `PublicHttpClient`, `libargon2` FFI + isolate hashing, fail-closed reverse-proxy trust & IPv6 `/64` rate limiting, `shelf` security/CSRF middleware, secret redaction, SQLite WAL/`BEGIN IMMEDIATE` helpers, hardened `ArchiveExtractor`, Fulfillment Protocol v1 & Runner RPC v1 DTOs/clients, Prowlarr + SABnzbd + qBittorrent + `RemotePathMapper`, and OpenAPI 3.1 route-coverage verification.
- **`packages/uniseerr_dlsite`** — Clean retail DLsite public catalog, per-user Play v3 purchased library sync, and standard archive client (zero DRM circumvention or tile descrambling).

## Development

```bash
dart pub get
dart analyze --fatal-infos
dart format --output=none --set-exit-if-changed .
dart test
```
