# SaftyNetExplore

Research utilities for observing Android SafetyNet / Play Integrity behavior.

## Contents

- `classic-integrity-trigger/`: minimal Android app that triggers Play Integrity classic token requests.
- `frida/hook_integrity_surfaces.js`: read-only Frida probe for observing integrity-related Java and native surfaces.
- `frida/README_integrity_surfaces_zh.md`: Chinese usage notes for the Frida probe.

The tooling is intended for controlled research and diagnostics. It does not modify Play Integrity verdicts, forge device properties, or include server-side credentials.

