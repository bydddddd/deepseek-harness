# Agent Note: Credential at-rest encryption and fail-closed wire redaction

Status: implemented

English | [中文](2026-08-16-credential-at-rest-encryption-and-wire-redaction.zh.md)

## Problem

Three security gaps on the wire and at rest:

1. `settings` redaction was fail-open — a `role('secret')` field reachable only
   through a union/intersection member, or inside a `transform`/`lazy` wrapper,
   crossed the wire verbatim with nothing recording that it was missed
   (`TODO(settings-wire-redaction): Fail closed instead`).
2. The API gateway echoed raw `String(error)` text into every error response
   (`err()`), leaking absolute paths, provider URLs, and secret-shaped tokens
   to the wire; `host.describe` also served a hardcoded `'0.0.1'` version.
3. Credentials were stored as plaintext in `$DSH_HOME/.credentials.yaml`; on
   Windows the owner-only mode is not an enforceable boundary the way POSIX
   permissions are.

## Decision

- **`dsh-settings/redact` fails closed.** The walker unwraps `transform` and
  `lazy` nodes (so secrets declared inside them are still stripped), handles
  `tuple` members, passes secret-free unions/intersections through (covering
  schemastery types implemented as unions, e.g. `date`), and throws
  `RedactionError` when a secret is declared inside a union/intersection member
  or the walker meets an unknown node type — never returning the value
  unredacted. `RedactionError` is exported for callers and tests.
- **`dsh-host-apiproxy` sanitizes every error payload at the `err()` seam.**
  `redactForWire` strips Windows/POSIX absolute paths (`<path>`), URL
  credentials/query strings (`<url>`), secret-shaped tokens (`<secret>`), and
  control characters, and caps length; `sanitizeErrorPayload` applies it to
  `message` and prose detail fields (`reason`/`detail`/`message`/
  `description`/`error`) while keeping functional identifier fields
  (`path`, `sessionId`, ...) intact. `host.describe` now reports the live
  package version read from the apiproxy manifest instead of `'0.0.1'`.
- **`dsh-credentials-local` encrypts at rest on Windows.** A new `dpapi.ts`
  module lazily loads koffi and wraps values with `CryptProtectData` under the
  current user's DPAPI key, stored as `enc:dpapi:<base64>`; the in-memory
  snapshot stays plaintext. A `encryptAtRest` config (default: true on
  Windows, false elsewhere) controls the behavior. Legacy plaintext documents
  migrate in one fire-and-forget pass on load (never awaited inside the
  writer lock, which would deadlock the operation chain); a prefixed value on
  a non-Windows platform fails loud rather than serving ciphertext.

## Alternatives considered

**Keep the two `encodeSegment` mirrors in sync instead of sharing.** The
spill backend deliberately stays decoupled from the JSONL storage backend
(documented with `jscpd:ignore`); no source change was made there — the
artifact-level cleanup of stale typert-hash files is handled by
`pnpm run clean`.

**Encrypt unconditionally on every platform.** Rejected: POSIX owner-only
mode (0600) is the enforced boundary there, and DPAPI would add a native
dependency for no additional protection.

## Consequences

- Wire error messages lose deployment internals (paths/URLs/tokens) while
  staying human-readable; logs keep the raw text.
- Settings schemas that model secrets inside union/intersection members must
  move them into object/array/dict containers or the redactor throws —
  fail-closed by design.
- Windows users' credential files become user-bound ciphertext after first
  boot; raw file copies no longer carry the plaintext.
- `dsh-credentials-local` gains a `koffi` dependency (lazily loaded) and an
  `encryptAtRest` config key; existing tests boot with it disabled to keep
  their plaintext-file semantics, and a new `dpapi.spec.ts` covers the
  encrypted path (Windows-gated).
