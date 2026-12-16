# A15 TSS Lab

This is a localhost-only protocol research utility. It is **not** Apple's TSS, does not impersonate Apple's cryptographic authority, and cannot authorise or perform a restore.

## Run the local test server

Windows PowerShell:
```powershell
py -3 tss-lab/server.py
```

Fedora:
```bash
python3 tss-lab/server.py
```

Health check (in a second terminal):
```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

The server accepts direct plist/JSON request bodies and URL-encoded `REQUEST_STRING` bodies. It logs parsed metadata with ECID, APNonce, generator, serial and other identifiers redacted. Opaque request bodies are not printed. The response is always marked analysis-only and contains no ticket or authorisation.

## Offline request analyzer

Save a captured TSS request body as a file. The analyzer accepts an XML/binary plist or a URL-encoded form containing `REQUEST_STRING`.

```powershell
py -3 tss-lab/request_analyzer.py .\captured-request.bin
```

Optionally compare it with a local SHSH2 plist:

```powershell
py -3 tss-lab/request_analyzer.py .\captured-request.bin --blob "E:\Iphone 13 Mini Blobs\your-blob.shsh2"
```

It reports whether ECID and APNonce fields are present and whether their values match. Actual values are never printed. A match is only a preliminary check: it does **not** prove the ticket is valid, that the target build matches, or that SEP/baseband and other restore requirements are compatible.

## Tests

From the repository root:

```powershell
py -3 -m unittest discover -s tests -v
```

## Safety boundary

The server binds to `127.0.0.1`, returns test-only responses, and does not proxy or redirect device traffic. The analyzer is offline and read-only. Neither tool creates Apple signatures or restore tickets. The server is **not a restore endpoint** and must not be configured as one for a real iPhone.
