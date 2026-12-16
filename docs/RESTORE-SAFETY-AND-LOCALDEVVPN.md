# Restore safety and LocalDevVPN preservation

## Current project target

- Device: iPhone 13 mini, product type iPhone14,4, A15 / T8110.
- Target IPSW: iOS 17.3.1, build 21D61.
- The local TSS lab is a protocol-analysis tool. It does not produce Apple's personalised restore authorisation.

## Why a local TSS response is not enough

Apple's personalised restore process includes cryptographic measurements, an anti-replay value and the device ECID. Apple's authorisation server signs the result, and the device verifies that signature in its boot chain. A local server can parse requests and emulate HTTP/protocol behaviour, but cannot create an Apple-trusted signature.

A functional downgrade therefore requires a separately verified device-side vulnerability or another legitimate authorisation path. Do not treat a syntactically plausible TSS response as evidence that a restore can succeed.

## LocalDevVPN: do not risk it

LocalDevVPN has been removed from the App Store, according to its upstream project. If it is installed and working, do not delete, offload, reset or restore the phone while preserving it is a priority.

Before any future restore experiment:

1. Confirm LocalDevVPN is installed (not offloaded) and currently works.
2. Check whether it can still be redownloaded from the Apple Account's purchase history. Do not assume it can.
3. Preserve any LocalDevVPN IPA or other legitimate installation artifact already available to you, plus its configuration. An IPA alone may not be installable without the required VPN/network-extension entitlement and signing.
4. Export or separately preserve SideStore pairing files, certificates and other setup data. An ordinary device backup does not guarantee that app binaries or every VPN profile will be restored.
5. Make and verify an encrypted computer backup, but do not treat that backup as a guarantee that LocalDevVPN can be reinstalled.
6. Do not proceed with a restore until there is a tested recovery/reinstallation route for LocalDevVPN and a clear understanding of the restore's data-loss risk.

The upstream LocalDevVPN project states that previously acquired users may be able to redownload it from purchase history, while other installation methods require building/sideloading and the VPN entitlement:
https://github.com/jkcoxson/LocalDevVPN

SideInstaller has also documented a WireGuard-based loopback alternative. It is not identical in every use case: its documented limitations include needing SideInstaller/SideStore to be running and lack of the LocalDevVPN mobile-data workflow:
https://github.com/FrizzleM/SideInstaller

## Testing policy

- Keep the TSS lab bound to localhost.
- Use synthetic requests and test fixtures first.
- Do not point a real restore client or phone at a fake-success response.
- Do not enter recovery/DFU or start a restore as part of protocol tests.
- Any future device test requires a demonstrated, independently verified exploit/authorisation method, a complete backup, and an explicit go/no-go review.
