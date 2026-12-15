# Safety rules

- Never commit SHSH2 blobs, ECIDs, APNonces, generators, serial numbers, UDIDs, pairing records or backups.
- Keep multiple offline copies of original blobs.
- Do not erase, update, enter recovery/DFU, or start a restore during exploratory testing.
- A blob alone does not prove a restore is possible. Device, build, nonce, generator, SEP, baseband and restore-tool compatibility matter.
- A homemade server cannot mint Apple's cryptographic signatures.
- Do not run untrusted downgrade utilities on a personal device.
- Do not attempt a restore without a verified device-specific method, a complete backup and a recovery plan.

For every finding, record exact model/build, source URL, date accessed, reproduction status, confidence and known risks.
