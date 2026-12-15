# Feasibility assessment

## Target pair
- Device: iPhone14,4 (iPhone 13 mini, A15)
- Current version reported: iOS 27.2.1
- Desired target: iOS 17.3.1 or earlier

## Preliminary assessment

| Question | Assessment |
|---|---|
| Can an iTunes/iCloud backup downgrade iOS? | No. Backups contain user data/settings, not installable firmware. |
| Can another person's SHSH2 blob be reused? | No; tickets are personalized to device and restore parameters. |
| Can a homemade server forge Apple's ticket? | No known method; device-side cryptographic verification remains. |
| Do iOS 27.x blobs authorize iOS 17.x? | No; authorization is build-specific. |
| Does a saved blob guarantee a restore? | No; other compatibility requirements apply. |
| Is an iPhone14,4 restore to 17.3.1 established here? | No. |

## Evidence required before any conclusion
- Exact target IPSW build and signing status, dated.
- Primary-source description of restore security constraints.
- Local SHSH2 metadata and nonce match (never publish sensitive values).
- SEP/baseband compatibility analysis.
- Documented, reproducible method for this exact device/build pair.

No restore instructions should be published until prerequisites are independently verified.
