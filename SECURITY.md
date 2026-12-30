# Security and device-safety policy

`kl8rescue` is a low-level device recovery tool: it talks to MediaTek BROM/
preloader/DA endpoints and writes to UFS storage. Bugs in the tool's gates can
directly affect a phone's bootability, so reports about safety-gate bypasses
are treated as security issues.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## What counts as a security or safety issue

Please report privately if you find any way to make the tool:

- write, select or plan a write to `efuse` or `seccfg`;
- write a raw preloader or an invalid `UFS_BOOT` wrapper;
- write a `vbmeta*` image that fails the AVB0 self-hash/flags check without an
  explicit `--force-vbmeta`;
- skip partition-table name/start/size validation or UFS logical-unit bounds
  before `WRITE-FLASH`;
- accept missing or mismatched vendor assets (`da1.bin`, `da2.bin`,
  `v5_auth`);
- send `CMD:CAN-HIGHER-USB-SPEED`, `CM_Request_Device_Eject`, or similar
  operations the tool is designed to avoid;
- leak local paths, device identifiers or vendor binaries through logs, CLI
  output, packaged artifacts or error messages.

## How to report

1. Use GitHub's **private vulnerability reporting** on the repository
   (`Security` tab -> `Report a vulnerability`).
2. Include the tool version/commit, platform, exact command, synthetic
   reproduction if possible, and the safety invariant that fails.
3. Do **not** include vendor binaries, full firmware, full dumps, IMEI, serial
   numbers or personal paths. A minimal log excerpt with redacted paths is
   enough.
4. If private reporting is unavailable, open a minimal public issue that only
   asks for a private contact channel; do not post exploit details.

Please give the maintainers a chance to reproduce and patch before public
disclosure. There is no bug bounty; credit will be given in `CHANGELOG.md`
unless you prefer otherwise.

## Out of scope

- Problems caused by using non-stock firmware, wrong packages, other device
  models or modified hardware.
- Damage from flashing a device when the documented gates and preflight steps
  were bypassed or ignored.
- Vulnerabilities in vendor firmware, DA binaries, SP Flash Tool or third-party
  tools; report those to their respective vendors.
- Requests to redistribute proprietary firmware or auth blobs.

## Device data hygiene

Logs under `work/logs/` can contain local paths, device paths and firmware
metadata. Treat them as sensitive; redact before sharing. `work/` and local
vendor assets are gitignored by default and should never be committed.
