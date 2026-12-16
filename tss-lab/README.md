# A15 TSS Lab

This is a **localhost-only protocol research harness**, not an Apple TSS replacement.

## Requirements

- Python 3.10 or newer
- No third-party packages

## Windows

Open PowerShell in the repository folder:

```powershell
py -3 tss-lab/server.py
```

In another PowerShell window, check it:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

Send a harmless sample request:

```powershell
'{"ProductType":"iPhone14,4","ProductVersion":"17.3.1","ECID":"example-only"}' | Set-Content -NoNewline sample.json
curl.exe -X POST http://127.0.0.1:8765/tss -H "Content-Type: application/json" --data-binary "@sample.json"
```

## Fedora / Linux

```bash
python3 tss-lab/server.py
```

In another terminal:

```bash
curl http://127.0.0.1:8765/health
curl -X POST http://127.0.0.1:8765/tss \
  -H 'Content-Type: application/json' \
  --data '{"ProductType":"iPhone14,4","ProductVersion":"17.3.1","ECID":"example-only"}'
```

Stop the server with Ctrl+C.

## Trust-chain teaching demo

```bash
python tss-lab/trust_demo.py
```

On Windows use `py -3 tss-lab/trust_demo.py`.

## Important boundaries

- The server binds only to 127.0.0.1.
- It does not impersonate Apple to a connected iPhone, alter DNS, install certificates, or intercept device traffic.
- It parses and logs test requests with common sensitive fields redacted.
- Its response is deliberately not a valid TSS authorization ticket.
- The trust demo uses toy HMAC solely to illustrate that a verifier accepts a matching key and rejects a different one. It is not Apple's public-key signing system.
- Neither component can make an unsigned IPSW install on an iPhone.
- Never paste real ECIDs, APNonces, serial numbers, SHSH blobs, or device backups into public issues or commits.
