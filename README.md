# A15 Downgrade Research

Research into restore feasibility for Apple A15 devices, initially iPhone 13 mini (iPhone14,4).

> **Research only. No working downgrade method is established.** A custom TSS-like server cannot forge Apple's cryptographic signatures or make unsigned firmware trusted by the device.

## Objectives

- Document TSS and personalized-restore concepts and A15 constraints.
- Catalogue primary-source research for exact device/build pairs.
- Inspect local SHSH2 files safely without publishing sensitive contents.
- Determine whether documented restore paths apply to iPhone14,4.
- Provide a local, non-authoritative request-analysis and response-simulation lab.

## Current capabilities

- Read-only SHSH2 metadata inspection: `tools/shsh_inspect.py`.
- Offline IPSW BuildManifest inspection: `tools/ipsw_manifest.py`.
- Offline TSS request and SHSH2 metadata comparison: `tss-lab/request_analyzer.py`.
- Offline request-to-BuildManifest metadata comparison: `tss-lab/request_model.py`.
- Localhost-only HTTP request receiver with redaction: `tss-lab/server.py`.
- Deterministic analysis-only response construction: `tss-lab/response_builder.py`.
- Response contract: `schemas/response.schema.json`.

The local server accepts test data and returns a clearly labeled analysis response. It does not proxy Apple, create signatures or tickets, authorize restores, or connect to an iPhone. A metadata match is not proof that a restore is possible.

## Initial research target

- Device: iPhone 13 mini / iPhone14,4 / A15.
- Current version reported by owner: iOS 27.0.
- Desired historical target: iOS 17.3.1 or earlier (build 21D61).

Firmware signing status changes. Record exact build numbers and dated primary sources for all claims.

## Run the tools

Read-only SHSH2 inspection:

```bash
python tools/shsh_inspect.py path/to/blob.shsh2
```

Inspect an IPSW BuildManifest:

```bash
python tools/ipsw_manifest.py path/to/firmware.ipsw --product iPhone14,4
```

Run the local TSS lab:

```bash
python tss-lab/server.py
```

Check its health endpoint in a second terminal:

```bash
curl http://127.0.0.1:8765/health
```

See [tss-lab/README.md](tss-lab/README.md) for request formats, Windows instructions, and the response contract.

Run all tests:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions also compiles the Python files and runs the test suite on pushes to `main` and pull requests.

## Research documentation

- [Restore protocol](docs/RESTORE-PROTOCOL.md)
- [Feasibility assessment](docs/FEASIBILITY.md)
- [Research log](docs/RESEARCH.md)
- [Legacy iOS Kit compatibility review](docs/LEGACY-IOS-KIT-REVIEW.md)
- [Safety rules](SAFETY.md)
- [A15 trust-chain research](docs/TRUST-CHAIN.md)
- [BuildManifest analyser guide](docs/BUILD-MANIFEST.md)

## Data safety

Never commit SHSH blobs, ECIDs, APNonces, generators, backups, serial numbers, or other personal device data. The analyzer and local server redact common identifiers, but users should still treat captured requests and blobs as sensitive.

This independent research project is not affiliated with Apple.
