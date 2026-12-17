# Matrix-Rust-SDK Node.js Bindings

## UNRELEASED

-   Exclude unused features from the `matrix-sdk-sqlite` crate in the built library. [#121](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/121)

## v0.8.0 - 2026-12-17

-   **SECURITY** Update matrix-rust-sdk to `0.20.1`, which includes fixes for the following advisories:

        -   MATRIXSEC-2026-1882 (Critical, [GHSA-f7mj-mq4w-h54w](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-f7mj-mq4w-h54w))

        -   MATRIXSEC-2026-1897 (Critical, [GHSA-45gv-27rj-p9hg](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-45gv-27rj-p9hg))

        -   MATRIXSEC-2026-1903 (Critical, [GHSA-847h-2gmw-xp5h](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-847h-2gmw-xp5h))

        -   MATRIXSEC-2026-1894 (Critical, [GHSA-88h7-52fr-r3r8](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-88h7-52fr-r3r8))

-   **SECURITY** Update serde_json to `1.0.157`, which includes a fix to [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650).

-   Update matrix-rust-sdk to `0.20.0`, which includes the following changes relevant to these bindings:

    -   matrix-sdk-crypto:

        -   Improvements to the logging written when handling interactive verification.
            ([#7441](https://github.com/matrix-org/matrix-rust-sdk/pull/7441))

        -   Restore the logging of the user and device ID when creating an OlmMachine
            ([#7064](https://github.com/matrix-org/matrix-rust-sdk/pull/7064))

        -   Room keys imported from a backup or file export are no longer made
            undecryptable under the `CrossSignedOrLegacy` trust requirement once the
            sender's device is fetched via `/keys/query`. Previously, the device lookup
            replaced the session's sender data with less useful data, dropping its legacy
            flag, and its events failed with "The sending device is not known".
            ([#7172](https://github.com/matrix-org/matrix-rust-sdk/pull/7172))

        -   [**breaking**] The `shared_history` flag of `m.room_key` contents, exported
            room keys and backed-up room keys is now (de)serialized as `shared_history`,
            as defined in the Matrix specification, instead of `m.shared_history`. The
            previous `m.shared_history` name and the unstable
            `org.matrix.msc3061.shared_history` name are still accepted when
            deserializing. Previously, keys from spec-compliant senders were treated as
            not shareable with newly invited users. Versions of the SDK before this change
            do not recognize the `shared_history` name, so they read keys, exports, and
            backups written by this version as not shareable.
            ([#7190](https://github.com/matrix-org/matrix-rust-sdk/pull/7190))

        -   Decrypted `m.room_key` to-device events passed to the application now keep
            their `shared_history` flag. Previously, the flag was dropped when the session
            key was zeroized, so applications always saw it as `false`.
            ([#7256](https://github.com/matrix-org/matrix-rust-sdk/pull/7256))

        -   Ignore in-room verification requests addressed to another user, instead of
            surfacing them to every non-sender member of a room with more than two
            members. ([#7269](https://github.com/matrix-org/matrix-rust-sdk/pull/7269))

        -   SAS verification now cancels with `m.mismatched_commitment` instead of
            `m.key_mismatch` when the public key in the other side's
            `m.key.verification.key` event doesn't match the commitment from its
            `m.key.verification.accept` event, as the spec requires.
            ([#7270](https://github.com/matrix-org/matrix-rust-sdk/pull/7270))

        -   Decryption now retains the sticky marker of
            [MSC4354](https://github.com/matrix-org/matrix-spec-proposals/pull/4354) (the
            top-level `sticky` or `msc4354_sticky` property of the encrypted envelope) on
            the decrypted event.
            ([#7508](https://github.com/matrix-org/matrix-rust-sdk/pull/7508))

    -   matrix-sdk-sqlite:

        -   `PRAGMA cache_size` and `PRAGMA journal_size_limit` are per-connection
            settings, but they were applied to a single connection when a store was
            opened. The connection pool manager now applies them to every connection it
            creates. ([#6948](https://github.com/matrix-org/matrix-rust-sdk/pull/6948))

        -   Dropping a SQLite store from a thread that isn't running within a Tokio
            runtime (e.g. a foreign thread through the FFI bindings) doesn't panic
            anymore. The store's connections are now dropped within the runtime that was
            used to open it.

            Added a `SqliteConnections` wrapper (containing the old `SqliteConnections`
            struct, which is now `SqliteConnectionsInner`) that will ensure SQLite
            connections are properly dropped in the correct runtime.
            ([#7286](https://github.com/matrix-org/matrix-rust-sdk/pull/7286))

-   Various other dependency updates.

## v0.7.0 - 2026-11-11

-   Update matrix-rust-sdk to `0.19.1`:

    -   (No significant changes for matrix-rust-sdk-crypto)

-   Update vodozemac to 0.11.2, which fixes a panic when decoding Ed25519 keys
    from Base64, along with several zeroization issues.
    ([0.11.2](https://github.com/matrix-org/vodozemac/releases/tag/0.11.2))

## v0.6.6 - 2026-08-13

-   Don't check git branch etc. on publish in release workflow [#105](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/105)

## v0.6.5 - 2026-08-12

-   Fix usage of RUST_TOOLCHAIN_VERSION CI variable [#103](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/103)

## v0.6.4 - 2026-08-12

-   Pin the Rust toolchain to fix aarch musl build [#101](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/101)

## v0.6.3 - 2026-08-11

-   Fix the aarch64 musl build [#99](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/99)

## v0.6.2 - 2026-08-10

-   Add arm64 musl to prebuilt list. ([#87](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/87))
-   Avoid downloading the prebuilt binary on every `npm install`. ([#42](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/42))
-   Correct the README's instructions for how to build with tracing enabled. ([#97](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/97))
-   Add method `OlmMachine.queryKeysForUsers` to build an out-of-band key request. ([#96](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/96))
-   Update matrix-rust-sdk to `90db5fe3`.
-   Disable automatic room key forwarding. ([#95](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/95))
-   Add prebuilt binary for `linux-riscv64-gnu`. ([#45](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/45))

## v0.6.1 - 2026-06-12

-   Update matrix-rust-sdk to `0.18.0`:
    -   Upgrade Ruma to 0.16.0, fixing a deserialization issue for `m.key.verification.accept` events. ([#6628](https://github.com/matrix-org/matrix-rust-sdk/pulls/6628))
-   Fix support for x86 on Linux. [[#88](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/88))
-   Allow configurable `MATRIX_SDK_CRYPTO_DOWNLOADS_BASE_URL`. ([#71](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/71))

## v0.6.0 - 2026-05-18

-   Update matrix-rust-sdk to 0.17.0

    -   **SECURITY** (High): Check the user ID in the `sender_device_keys` property of Olm-encrypted to-device events to prevent sender spoofing by homeserver owners.
        Resolves [CVE-2026-45056](https://www.cve.org/CVERecord?id=CVE-2026-45056) / [GHSA-wfq4-36m3-9g42](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-wfq4-36m3-9g42).
        ([#6553](https://github.com/matrix-org/matrix-rust-sdk/pull/6553))
    -   **BREAKING:** The `only_allow_trusted_devices` and
        `error_on_verified_user_problem` fields of the `EncryptionSettings` have
        been replaced with the `CollectStrategy` enum.
    -   **BREAKING:** The `ShieldStateCode::SentInClear` enum variant has been
        removed.
    -   **BREAKING:** A new `ShieldStateCode::MismatchedSender` enum variant has been
        added.

-   Add support for Node.JS 26, and drop support for Node.JS 25. [#76](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/76)
-   Support Node-API Version 8. [#77](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/77)

## v0.5.1 - 2026-04-22

-   Try to fix release script. [#72](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/72)

## v0.5.0 - 2026-04-20

-   Support Node.JS 25, drop support for 22. [#68](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/68)
-   `OlmMachine.bootstrap_cross_signing` now returns the requests required to
    upload the cross-signing keys to the server. [#67](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/67)
-   Add new functions `OlmMachine.export_secrets_for_secret_storage` and
    `OlmMachine.import_secrets_from_secret_storage`, along with associated
    types, for reading and writing to Secret Storage. [#67](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/67)
-   Add a new function `OlmMachine.get_device` to get information about a
    device. [#67](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/67)

## v0.4.0 - 2026-01-08

-   Fix malformed `/keys/upload`, `/keys/query` and `/keys/claim` requests. [#56](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/56)

## v0.4.0-beta.1 - 2025-08-11

-   Update matrix-rust-sdk dependency to 0.9.0.
-   Support Node.JS 24, drop support for 18, 20.
-   Support Rust 1.77.
-   Minimum supported glibc version is now `2.35` (Ubuntu 22.04+ compatible). Support has been dropped for prior versions.
-   `RoomId` no longer has a `serverName` property, and is allowed to not have a server name component.
    This is a breaking change.

## 0.3.0-beta.1 - 2024-11-18

-   Update matrix-rust-sdk dependency.
-   The SignedCurve25519 algorithm is no longer supported.

## 0.2.0-beta.1 - 2024-06-11

-   Support Node.JS 22, drop support for 16, 19.
-   Update matrix-rust-sdk dependency.
-   `RoomId` no longer has a `localpart` property.

## 0.1.0-beta.12 - 2024-02-01

-   Add prebuilt library support for 390x. [#32](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/32)

## 0.1.0-beta.11 - 2023-09-05

-   Add `export_room_keys_for_session`. [#26](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/26)

## 0.1.0-beta.10 - 2023-08-11

-   Return `ToDeviceRequest` objects from `OlmMachine.share_room_key`. [#15](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/15)
-   Added documentation for the release process. [#21](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/21)

## 0.1.0-beta.9 - 2023-08-02

-   Update URL & tag in pre-built download script. [#13](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/13)

## 0.1.0-beta.8 - 2023-08-01

-   Don't skip downloading the native library when installing from npm.

## 0.1.0-beta.7 - 2023-08-01

-   Expose bindings for secure key backup. [#7](https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/pull/7)

## 0.1.0-beta.6 - 2023-04-26

-   Update supported Node.js versions. [#1822](https://github.com/matrix-org/matrix-rust-sdk/pull/1822)
-   Various bug fixes and improvements.

## 0.1.0-beta.5 - 2023-04-24

-   Build Node bindings against Ubuntu 20.04. [#1819](https://github.com/matrix-org/matrix-rust-sdk/pull/1819)
-   Various bug fixes and improvements.

## 0.1.0-beta.4 - 2023-04-14

-   Support a new sqlite storage type. [#1521](https://github.com/matrix-org/matrix-rust-sdk/pull/1521)
-   Various bug fixes and improvements.

## 0.1.0-beta.3 - 2022-11-03

-   [Fix the pre-built downloading script for Node.js 19.](https://github.com/matrix-org/matrix-rust-sdk/pull/1164)

## 0.1.0-beta.2 - 2022-09-28

## 0.1.0-beta.1 - 2022-07-14

-   Fixing broken download link, [#842](https://github.com/matrix-org/matrix-rust-sdk/issues/842)

## 0.1.0-beta.0 - 2022-07-12

Welcome to the first release of `matrix-sdk-crypto-nodejs`. This is a
Node.js binding for the Rust `matrix-sdk-crypto` library. This is a
no-network-IO implementation of a state machine, named `OlmMachine`,
that handles E2EE (End-to-End Encryption) for Matrix clients.

The goal of this binding is _not_ to cover the entirety of the
`matrix-sdk-crypto` API, but only what's required to build Matrix bots
or Matrix bridges (i.e. to connect different networks together via the
Matrix protocol).

This project replaces and deprecates a previous project, with the same
name and same goals, inside [the `matrix-rust-sdk-bindings`
repository](https://github.com/matrix-org/matrix-rust-sdk-bindings),
with the NPM package name `@turt2live/matrix-sdk-crypto-nodejs`. The
The new official package name is
`@matrix-org/matrix-sdk-crypto-nodejs`.

Note: All bindings are now part of [the `matrix-rust-sdk`
repository](https://github.com/matrix-org/matrix-rust-sdk) (see the
`bindings/` root directory).

[A documentation is available inside the new
`matrix-sdk-crypto-nodejs`
project](https://github.com/matrix-org/matrix-rust-sdk/tree/0bde5ccf38f8cda3865297a2d12ddcdaf4b80ca7/bindings/matrix-sdk-crypto-nodejs).
