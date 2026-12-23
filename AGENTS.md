# AGENTS.md — uniseerr_core Engineering Guidelines

Shared pure-Dart foundation workspace consumed by **UniSeerr**, **Inkarr**, and **Phonarr**.

## Core Invariants
- **Strict legal cleanliness:** Zero gray-area site scrapers, zero DRM circumvention or image tile descrambling, zero private hostnames/LAN/Tailscale IPs/credentials.
- **Strict one-way layering:** `errors/` & `security/` -> `storage/` & `files/` -> `fulfillment/`, `indexers/`, `openapi/` -> `uniseerr_dlsite`.
- **Fail-closed security:** DNS-pinned `PublicHttpClient` (blocking RFC1918, loopback, link-local, CGNAT `100.64.0.0/10`, IPv4-mapped IPv6, unique-local IPv6, and cross-origin redirect credential leaks), fail-closed `TRUSTED_PROXIES`, IPv6 `/64` rate limiting, constant-time secret comparison, `libargon2` via `dart:ffi` + `Isolate.run`, strict archive preflight.
- **No non-universal abbreviations** in identifiers, types, or logs. No sprawling private helper chains or part files.

## Verification Before Committing
```bash
dart analyze --fatal-infos
dart format --output=none --set-exit-if-changed .
dart test
```
