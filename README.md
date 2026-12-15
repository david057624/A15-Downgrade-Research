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
- Current version reported by owner: iOS 27.2.1
- Desired historical target: iOS 17.3.1 or earlier

## Repository
- [Restore protocol](docs/RESTORE-PROTOCOL.md)
- [Feasibility assessment](docs/FEASIBILITY.md)
- [Research log](docs/RESEARCH.md)
- [Safety rules](SAFETY.md)
- [Read-only SHSH2 inspector](tools/shsh_inspect.py)

## Run the inspector
```bash
python tools/shsh_inspect.py path/to/blob.shsh2
```
The tool reads a local plist only. It does not contact Apple or perform restores, and it deliberately hides ECID, nonce and generator values.

Firmware signing status changes. Record exact build numbers and dated primary sources for all claims. This independent project is not affiliated with Apple. Never commit blobs, ECIDs, APNonces, backups or other personal device data.
