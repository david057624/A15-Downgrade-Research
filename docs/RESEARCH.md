# Research log

## Main question
Can an iPhone 13 mini (iPhone14,4; A15) be restored from a newer iOS release to iOS 17.3.1 or earlier, and can protocol tooling assist?

## Current understanding
- Apple personalizes restore authorization; it is not an unsigned “yes”.
- SHSH2 blobs are device/build/nonce-specific. Another person's blob is not a substitute.
- Redirecting a client to a homemade server does not grant Apple's signing key.
- A blob for a currently signed build does not authorize a different older build.
- Restore feasibility also depends on SEP/baseband and device-generation constraints.

## Questions to research
1. Which restore components and ticket fields apply to iPhone14,4?
2. What exact constraints apply to A15 and the proposed target build?
3. Can local blob metadata be checked without exposing identifiers?
4. Are there documented, reproducible A15 downgrade paths for this exact device/build pair?

## Finding template
### YYYY-MM-DD — Finding
- Claim:
- Evidence/source:
- Device/build scope:
- Reproduced: yes/no
- Confidence: confirmed / likely / unverified
- Open questions:
