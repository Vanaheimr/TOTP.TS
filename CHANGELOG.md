# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
While the version number is below 1.0.0, breaking changes are released in minor
versions and are always listed first below.

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run: a release that
moved a single token would break deployed verifiers and printed QR codes, so no
entry below ever will.


## [Unreleased]

## [0.6.0] - 2026-12-29

### Changed (breaking)

- **Package moved from `@open-charging-cloud/totp` to `@vanaheimr/totp`** on npm.
- **Node.js 24.11.0 is the new minimum** (`engines.node >= 24.11.0`).
- **A shared secret or an alphabet with a U+FEFF (byte order mark) or a
  U+0085 (next line) in it is rejected**, wherever the character stands. The
  first is whitespace to JavaScript and an ordinary character to C#, the
  second the other way round, so the same secret yielded different tokens in
  TOTP.ts and in Vanaheimr Hermod. The specification names its whitespace
  characters now, and both implementations follow that list instead of their
  language. Until now a U+FEFF around the secret was trimmed and a U+0085
  became part of the key: such a secret has to be provisioned again without
  it. Every other secret yields the tokens it always did.
- **The same goes for the login of `Authorization: TOTP`**: with a U+FEFF or a
  U+0085 in it `formatTOTPAuthorization()` refuses to send it and
  `parseTOTPAuthorization()` rejects the header, section 5.1 of the HTTP
  authentication specification. A U+FEFF around the login used to be trimmed.
- **`Authorization: TOTP` rejects Base64 with non-zero unused trailing bits**
  (RFC 4648 section 3.5), matching TOTP.NET/Hermod, TOTP.rs and TOTP.py.
- **Strict RFC 9110 `Authorization: TOTP` auth-param parsing**: trailing commas,
  empty list elements, non-`tchar` parameter names/unquoted values, unquoted
  padded Base64 and non-OWS outer whitespace are rejected (HTTP auth spec v1.0).

### Added

- **SHA-3 hash algorithms**: `sha3-256`, `sha3-384` and `sha3-512` via
  `@noble/hashes/sha3.js` (no new dependency).
- **`endTime` in `TOTPResult`** (Unix seconds at which `next` becomes `current`)
  and exported default constants (`DEFAULT_VALIDITY_TIME`, `DEFAULT_TOTP_LENGTH`,
  `DEFAULT_ALPHABET`, `DEFAULT_HASH_ALGORITHM`).
- **Standalone `TOTP` request header (section 6)**: `formatTOTPHeader()` and
  `parseTOTPHeader()` (`TOTPHeaderType`, `TOTPHTTPHeader`).
- **Appendix B configuration JSON**: `parseTOTPConfig()` (including legacy
  `totpLength` with conflict detection) and `formatTOTPConfig()`.
- **OCPP / dynamic QR URL templates**: `processURLTemplate()` and
  `generateURL()`.
- **`verifyTOTP(totp, options)`**: whether a token is the one of the previous,
  the current or the next time slot, compared in constant time. It takes the
  options of `generateTOTPs()`, and `tlsChannelBinding: true` for a login that
  takes bound tokens only: without `tlsExporterMaterial` it accepts nothing.
  Until now every server had to write this comparison itself.

### Fixed

- `TLSExporter` now accepts Node's `tls.TLSSocket` cleanly under `@types/node`
  26 (verified by a real Node TLS v1.3 handshake test in `test/tls.test.ts`).
- An alphabet with characters outside the Basic Multilingual Plane, emoji for
  example, is rejected with a message that says so. It used to be rejected
  for "duplicate characters" it did not have.
- `verifyTOTP()` now validates `options` before rejecting a channel-bound login
  without `tlsExporterMaterial`, matching `TOTP.rs` and `TOTP.py` instead of
  hiding invalid configurations behind `false`.
- `formatTOTPAuthorization()` and `parseTOTPAuthorization()` guard `null` and
  `undefined` inputs from untyped JavaScript callers with their documented
  error messages instead of throwing a `TypeError`.


## [0.5.0] - 2026-11-20

### Changed (breaking)

- **`Authorization: TOTP` carries no `tlscb` any more.** The HTTP
  authentication specification withdrew the in-band binding flag: whether a
  token is bound to the TLS session is part of the login's configuration, on
  both sides, so a client cannot talk a binding down (Vanaheimr Hermod
  `2c8a5d72` did the same). `formatTOTPAuthorization({ login, totp })` writes
  no `tlscb` - a `tlscb` a 0.4.0 caller still passes is ignored - and
  `parseTOTPAuthorization()` returns `{ login, totp }`: a `tlscb` in the
  header, whatever its value, is ignored like any unknown parameter instead
  of being parsed or rejected. Generate the token with or without
  `tlsExporterMaterial` as the login is configured. The 31
  `httpAuthentication` conformance vectors run as before. Token values are
  unchanged.


## [0.4.0] - 2026-11-03

### Added

- **TLS v1.3 channel binding** (token format specification, section 6): the
  new optional `tlsExporterMaterial` - in the options object, or as the
  seventh positional argument - HMACs every token once more with exporter
  material of the TLS session, so a captured token is useless on any other
  connection. Empty material means no binding. `tlsExporterMaterialOf(socket)`
  derives the material from a Node `TLSSocket` (label
  `EXPORTER-Time-Based-One-Time-Password-v1`, exported as
  `TLS_EXPORTER_LABEL`; 32 bytes, empty context) and refuses anything but
  TLS v1.3. The three `tlsChannelBinding` conformance vectors run now
  instead of being skipped, byte-identical with the C# `TOTPGenerator`.
  Unbound tokens are unchanged.
- **`Authorization: TOTP`** (HTTP authentication specification, section 5,
  a draft): `formatTOTPAuthorization({ login, totp, tlscb })` builds the
  canonical header value, `parseTOTPAuthorization(header)` parses one back
  and throws on malformed credentials. `tlscb` defaults to `true`. All 31
  `httpAuthentication` conformance vectors run now - round trips, lenient
  parsing, and the headers parsers must reject - so the suite skips nothing
  any more.


## [0.3.1] - 2026-09-05

### Changed

- The repository URLs name `TOTP.TS`, the spelling the repository actually
  has. Metadata only - no code, no token value and no API changed. It needs a
  release of its own because npm serves `repository`, `homepage` and the README
  from the published version and lets no version be edited afterwards, so 0.3.0
  will keep pointing at the old spelling forever.


## [0.3.0] - 2026-09-05

### Breaking

- **`engines.node` is now `>=20.19.0`**, up from `>=18`. Not a change of what
  the library uses - it needs less of Node than before - but of what it depends
  on: `@noble/hashes` sets that floor, and claiming `>=18` would promise an
  installation that cannot resolve.

### Added

- **The library runs wherever the tokens are needed**: Node, browsers, bundler
  output (webpack, Vite, esbuild, Rollup), Cordova, Deno, service workers.
  Two lines used to keep it out of three of those four.

  `node:crypto` was the harder one: webpack refuses the scheme with an
  `UnhandledSchemeError` before `resolve.alias` or `resolve.fallback` ever see
  the request, so a browser consumer could not paper over it from its own
  config - it had to replace the module. The HMAC now comes from
  [`@noble/hashes`](https://github.com/paulmillr/noble-hashes), this package's
  first runtime dependency. That choice is also what keeps `generateTOTPs()`
  **synchronous**: WebCrypto computes the same digest in a browser, but only
  asynchronously, which would turn the function into a promise for every caller
  that exists.

  `Buffer` was the quieter one: present in some bundles, absent in others, so
  depending on it made a consumer's success accidental.
  `Buffer.alloc(8).writeBigUInt64BE()` is now a `DataView` over eight bytes -
  the same big-endian slot number, everywhere - and `Buffer.from(secret)` a
  `TextEncoder`.

  No token value moved: the vendored conformance vectors pass unchanged, and
  spot checks across sha256/sha384/sha512 with custom alphabets and lengths
  produce byte-identical tokens before and after.

- **`test/portability.test.ts`** keeps it that way: it computes with
  `globalThis.Buffer` deleted, asserts that the built `dist/` imports nothing
  only Node has, and pins the API as synchronous.

- **ESLint**, with the same rule set as the other Open Charging Cloud
  TypeScript packages (`npm run lint`, `npm run verify`).

### Changed

- The `exports` map gained a `default` condition and `./package.json`, so
  resolvers that ask for neither `import` nor `require` - some bundlers, Deno,
  tooling that reads the version - find the package rather than failing.
- `tsconfig.json` now covers the tests and config files for the editor and the
  linter, while `tsconfig.build.json` emits `dist/` from `src/` alone. Same
  split as the other packages.
- The development toolchain matches the other packages: TypeScript 6,
  vitest 5, `@types/node` 26.


## [0.2.0] - 2026-06-17

### Added

- The conformance test suite runs against the vendored vectors of the
  specification, which now lives in
  [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers)
  and is executed against both this implementation and the C# `TOTPGenerator`
  in Vanaheimr Hermod.
- `sha384` and `sha512` alongside `sha256`.
- The documented quirks of the token format - the modulo bias of the alphabet
  mapping, the hash read as a ring buffer, and the unchecked UInt64 wrap of the
  previous slot within the first slot after the Unix epoch.


## [0.1.0] - 2026-06-17

### Added

- `generateTOTPs()`, converted from the earlier JavaScript implementation:
  previous, current and next token plus the remaining time of the current slot,
  from a shared secret, a slot duration, a token length, an alphabet, a
  timestamp and a hash algorithm.
