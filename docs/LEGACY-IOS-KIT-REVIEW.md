# Legacy iOS Kit compatibility review

**Review date:** 2026-12-16  
**Project target:** iPhone 13 mini / iPhone14,4 / A15  
**Target firmware under investigation:** iOS 17.3.1 / build 21D61

## Finding

Legacy iOS Kit is useful reference software for understanding established restore workflows on older Apple devices. It is **not currently documented as a downgrade/restore solution for this project's A15 target**.

The upstream README describes full restore/downgrade support for 32-bit devices and selected 64-bit devices through A7-A13. It says newer devices have only partial functionality, with limited features such as sideloading and other utilities. The documented SHSH-restore device list reaches older models, including iPhone X, and does not list A15 devices.

The upstream Restore/Downgrade documentation describes SHSH-based restores for its supported devices and notes that 64-bit restore options depend on SEP/baseband compatibility. That documentation must not be generalized to an iPhone 13 mini.

## What we can reuse as research

- Its documented separation of restore methods by device family.
- Its emphasis on exact device compatibility rather than assuming all 64-bit devices behave alike.
- Its treatment of SHSH blobs and SEP/baseband compatibility as separate constraints.
- Its troubleshooting and research history as a source of questions to validate independently.

These are research references, not evidence that its scripts, restore payloads, or workflows can be used on A15.

## What this means for A15-Downgrade-Research

1. Do not add Legacy iOS Kit as a dependency or claim it supports iPhone14,4 downgrades.
2. Do not copy an older-device restore workflow into this project and label it A15-compatible.
3. Keep the existing offline BuildManifest and SHSH2 analyzers device-agnostic where practical, but require explicit hardware-family support evidence before assigning a restore-feasibility result.
4. Add a compatibility classification that distinguishes:
   - `DOCUMENTED_SUPPORTED`: upstream documentation explicitly lists the device family and method.
   - `DOCUMENTED_UNSUPPORTED_OR_NOT_LISTED`: the upstream support matrix does not include the target.
   - `UNKNOWN`: insufficient evidence.
5. Continue investigating the exact iPhone14,4 / 21D61 combination independently. A matching product type or component digest is not restore authorization.

## Documentation discrepancy to resolve

The root README currently records the owner's current version as iOS 27.0, while `docs/FEASIBILITY.md` records iOS 27.2.1. Confirm the exact installed version and build from the device before using either value in analysis. Do not infer the build from the marketing version.

## Upstream references

- Legacy iOS Kit README: https://github.com/LukeZGD/Legacy-iOS-Kit
- Restore/Downgrade wiki: https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/Restore-Downgrade
- How to Use wiki: https://github.com/LukeZGD/Legacy-iOS-Kit/wiki/How-to-Use

This review is documentation-only. It does not provide restore instructions or establish that an A15 downgrade is possible.
