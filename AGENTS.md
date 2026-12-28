# TOTP.ts

The TypeScript implementation of the Open Charging Technology TOTP token
format, published as `@open-charging-cloud/totp`: `generateTOTPs()`,
`verifyTOTP()`, `tlsExporterMaterialOf()`, and the `Authorization: TOTP`
header. The API is documented in `README.md`.

These are **not** the codes of an authenticator app (RFC 6238). Do not bring
the derivation in line with that RFC.

## Rules

- **The token derivation is frozen.** Deployed verifiers and printed QR codes
  depend on every byte of it. The modulo bias, the hash read as a ring buffer
  and the wraparound of the slot before the Unix epoch look like bugs and are
  part of the format: document them, never fix them.
- **The specification decides, not this code.** It lives in
  [Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords):
  `totp-token-format.md` (final) and `totp-http-authentication.md` (final). C#
  ([TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) / Vanaheimr Hermod), Rust
  ([TOTP.RS](https://github.com/Vanaheimr/TOTP.RS)) and Python
  ([TOTP.PY](https://github.com/Vanaheimr/TOTP.PY)) implement the same.
  What is accepted or rejected here must be so there: change the specification
  and its vectors first, then all four.
- **Never edit `test/vectors/*.json`.** They are generated in Whitepapers and
  copied here byte for byte, via
  [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
  which fails when this copy drifts. Its `AGENTS.md` has the commands.
- **Nothing that only Node has**: no `node:` import, no `Buffer`, no `process`
  under `src/`. The library runs in browsers and bundles too, and
  `test/portability.test.ts` checks the build for it. ESLint does not catch it.
- **The API stays synchronous.** That is why the HMAC comes from
  `@noble/hashes`, the only runtime dependency, and not from WebCrypto.
- **Never `trim()` or `\s`** on a secret, an alphabet or a login: C#,
  JavaScript and Rust disagree about what whitespace is. Use
  `src/whitespace.ts`, which has the list of the specification.
- **The error messages of `generateTOTPs()` are part of the vectors**
  (`expectedError`), the same in every implementation.
- **Tokens are compared in constant time**, with all three slots, always. And a
  login that takes bound tokens only is never verified with a raw one.
- Say **login**, not user: it is a role, not necessarily a person.

## Layout

| Path | What |
| --- | --- |
| `src/index.ts` | generation, verification, TLS exporter material |
| `src/httpAuthentication.ts` | formats and parses `Authorization: TOTP` |
| `src/whitespace.ts` | whitespace as the specification lists it |
| `test/vectors.test.ts` | the vendored vectors, through both call styles |
| `test/index.test.ts`, `test/httpAuthentication.test.ts` | what no vector can say |
| `test/portability.test.ts` | reads `dist/`: no Node-only code in the build |
| `test/smoke.mjs` | the packed package on Node 20.19, where vitest cannot run |

## Build and test

```sh
npm ci
npm run verify
```

`verify` is the type check, ESLint without warnings, the build and the tests.
Use `npm test` rather than `vitest run` alone: the portability test reads
`dist/`, which only the build refreshes.

The tests need Node 22.12 or later, the package itself runs from 20.19 on
(`engines`). CI runs the tests on Ubuntu and Windows, and `test/smoke.mjs` on
exactly 20.19.0.

## Changes

- A new token value belongs into the vectors, not into a test here. Tests here
  are for properties no vector can express.
- Every change a caller can notice goes into `CHANGELOG.md` under
  `[Unreleased]`, breaking ones first. A changed token value is never one.
- Keep the README in step with the API, its examples included.
- Match the code around you: aligned columns, and comments that say why.
- After a change here, TOTPConformanceTests has to run its harness against it
  and move its pin.
