# A15 Downgrade Research

Research into restore feasibility for Apple A15 devices, initially iPhone 13 mini (iPhone14,4).

> **Research only. No working downgrade method is established.** A custom TSS-like server cannot forge Apple's cryptographic signatures or make unsigned firmware trusted by the device.

## Objectives
- Document TSS/personalized restore concepts and A15 constraints.
- Catalogue primary-source research for the exact device/build pair.
- Inspect local SHSH2 files safely, without publishing their sensitive contents.
- Determine whether any documented restore path applies to iPhone14,4.

## Initial target
- Device: iPhone 13 mini / iPhone14,4 / A15
- Current version reported by owner: iOS 27.0
- Desired historical target: iOS 17.3.1 or earlier

## Repository
- [Restore protocol](docs/RESTORE-PROTOCOL.md)
- [Feasibility assessment](docs/FEASIBILITY.md)
- [Research log](docs/RESEARCH.md)
- [Safety rules](SAFETY.md)
- [Read-only SHSH2 inspector](tools/shsh_inspect.py)
- [Local TSS protocol lab](tss-lab/README.md)\n- [Offline TSS request / SHSH2 analyzer](tss-lab/request_analyzer.py)\n- [Analyzer tests](tests/test_request_analyzer.py)
- [A15 trust-chain research](docs/TRUST-CHAIN.md)
- [Offline IPSW BuildManifest analyser](tools/ipsw_manifest.py)
- [BuildManifest analyser guide](docs/BUILD-MANIFEST.md)
- [BuildManifest analyser tests](tests/test_ipsw_manifest.py)

## Run the inspector
```bash
python tools/shsh_inspect.py path/to/blob.shsh2
```
The tool reads a local plist only. It does not contact Apple or perform restores, and it deliberately hides ECID, nonce and generator values.

## Run the local TSS lab
See [tss-lab/README.md](tss-lab/README.md) for Windows and Fedora instructions. The lab binds only to localhost, accepts test requests, redacts common identifiers, and returns an explicitly non-authoritative test response. It cannot authorize an iPhone restore or sign an IPSW.

Run the educational trust-chain demo with `python tss-lab/trust_demo.py`. It illustrates key matching only; it does not change the iPhone's hardware trust root.

Firmware signing status changes. Record exact build numbers and dated primary sources for all claims. This independent project is not affiliated with Apple. Never commit blobs, ECIDs, APNonces, backups or other personal device data.

## Inspect an IPSW
```powershell
py -3 tools/ipsw_manifest.py "C:\\path\\to\\firmware.ipsw" --product iPhone14,4
```
This reads only `BuildManifest.plist` from the IPSW archive. It reports metadata; it does not establish restore compatibility or bypass Apple's signing checks.
