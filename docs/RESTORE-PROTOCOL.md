# Restore protocol and TSS concepts

## High-level model
Restore software obtains device-specific authorization material from Apple's signing infrastructure. The ticket is cryptographically protected and bound to restore parameters. The device verifies authorization in its secure restore/boot chain. A third-party server cannot mint Apple's signatures.

## Terms
- **ECID:** Unique chip identifier used in device personalization.
- **APNonce:** Device-generated nonce involved in personalization and replay protection.
- **Generator:** A value used by some nonce-setting workflows; usefulness depends on device and tooling support.
- **SHSH2:** Common name for saved, device-specific restore authorization data.
- **SEP:** Secure Enclave firmware; compatibility can constrain restore combinations.
- **Baseband:** Cellular modem firmware; compatibility can also constrain restores.
- **Build number:** Identifies a specific firmware build; marketing version alone is insufficient.

## Custom server: realistic scope
A server can support protocol observation, request logging, parsing and controlled experiments with previously saved authorization data where a supported workflow exists. Redirecting requests does not create a valid Apple signature or bypass on-device verification.

## Safe implementation scope
Start offline and read-only: parse local SHSH2/plist files, extract non-secret product/build metadata, flag missing or mismatched fields, and never upload blobs or identifiers. No device restore operations.
