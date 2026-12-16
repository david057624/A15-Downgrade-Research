# IPSW BuildManifest analyser

Run from the repository root:

```powershell
py -3 tools/ipsw_manifest.py "C:\\path\\to\\firmware.ipsw" --product iPhone14,4
```

Add `--json` for machine-readable output. The tool opens the IPSW as a ZIP archive and reads only its root `BuildManifest.plist`; it does not extract the firmware.

It reports the IPSW's iOS version/build, supported product types, BuildIdentity device-class/variant metadata, and presence of notable manifest component entries (including SEP, baseband, restore ramdisk, kernel cache and Cryptex-related entries).

**Limitations:** this is metadata inspection, not a compatibility verdict. A component being present does not prove that its firmware is compatible with another iOS release. It does not validate an SHSH2 ticket, contact Apple's TSS, create signing responses, or authorize/perform a restore. The iPhone's restore chain still verifies Apple's cryptographic authorization.

For this project, the target product is `iPhone14,4` (iPhone 13 mini). Dopamine's published support ceiling for A15 devices is iOS 17.3.1, but that does not mean a device currently on a newer iOS can be downgraded to it.
