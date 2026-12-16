# A15 trust-chain research

## Can a PC-generated key replace Apple's restore trust key?

Not through a normal setting or a TSS response. Apple's documented iPhone boot process begins in immutable Boot ROM. The Boot ROM contains Apple's root certificate authority public key and verifies the next stage; later stages verify subsequent components. The restore authorization process also binds cryptographic measurements, an anti-replay value, and the device ECID into a signed response.

Consequently, changing a server URL or returning a response that says "signed" does not replace the public key embedded in the hardware trust chain.

## What this repository can investigate

- The format and fields of restore requests.
- The structure of public, documented Image4/TSS concepts.
- Whether a saved SHSH2 blob matches a specific device/build/nonce context.
- Publicly documented bootrom or restore vulnerabilities and their known device/iOS ranges.
- A toy trust-chain simulator for understanding why matching keys matter.

## What it cannot claim

- That a local server has Apple's private signing keys.
- That a self-generated key can be enrolled into the A15 Boot ROM.
- That a mock response is a valid APTicket.
- That iOS 17.3.1 can be restored on this device without a separately demonstrated, applicable vulnerability and compatible restore components.

## References

- [Apple Platform Security: Secure boot](https://support.apple.com/en-gb/guide/security/welcome/web)
- [Apple Platform Security: Secure software updates](https://support.apple.com/en-gb/guide/security/secf683e0b36/web)

This document is research guidance, not a restore procedure.
