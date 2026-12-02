# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to the [Haskell Package Versioning
Policy](https://pvp.haskell.org/).

## [0.1.0.0] - 2026-12-01

### Added

- Software WebAuthn authenticator: P-256 key generation, `fmt: none`
  registration attestation, and ES256 assertion signing.
- Parsing of `PublicKeyCredentialCreationOptions` and
  `PublicKeyCredentialRequestOptions` JSON.
- `Credential` type with JSON instances and owner-only file persistence.
- `WebAuthn.Client.Http`: enrollment and authentication against a relying
  party's options/verify endpoints, with a configurable `Endpoints` record and
  a `exampleEndpoints` adapter.
- Nix flake providing a dev shell with GHC 9.12.4, `cabal-install`, `hlint`
  and `ghcid`, plus `nix build` targets for the library and the test suite.
