# Changelog

All notable changes to this project are documented here. The format follows
approximately [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this
project uses semantic versioning.

## [1.0.0] - 2026-12-30

First public open-source-ready release.

### Added

- Standalone CLI + TUI recovery console for the Tecno KL8 (MediaTek MT6835 /
  Dimensity 6300, UFS), package `kl8rescue`.
- Single-handle unlock chain: preloader/BROM wait, BROM handshake, auth,
  DA1, stock DA2 boot, `SECURITY-SET-FLASH-POLICY` overflow, block-A handler
  installer and `DA.SLA` probe.
- Scatter-aware flash planner with presets (`preloader`, `vbmeta`,
  `bootchain`, `full`, `all`), per-partition selection, `--dry-run`
  prechecks, custom `flash-file`, READ-FLASH `verify` with resume, dumps and
  `expdb` decode.
- Fail-closed gates: wrapped preloader substitution and validation, AVB0
  vbmeta check, partition-table match, UFS logical-unit bounds, sparse
  expansion validation, and permanent exclusion of `efuse` and `seccfg` from
  all writes.
- Offline checks: `vbmeta-check`, `preloader-check`, `expdb-decode`, synthetic
  `selftest`, and 28+ offline unit tests including Unicorn simulation
  harnesses under `tests/sim/`.
- `assets status` / `assets import` commands plus `KL8RESCUE_ASSETS_DIR` for
  user-supplied vendor binaries (`da1.bin`, `da2.bin`, `v5_auth`).
- Documentation set: `README.md`, `docs/USAGE.md`, `docs/ARCHITECTURE.md`,
  `docs/PROTOCOL.md`, `docs/RECOVERY_PLAYBOOK.md`, `docs/PORTING.md`,
  `docs/SPFLASHTOOL_NOTES.md`.
- Open-source project files: MIT `LICENSE`, `.gitignore`, `CONTRIBUTING.md`,
  `SECURITY.md`, issue/PR templates and GitHub Actions CI.

### Changed

- Public packaging removes proprietary vendor binaries and local paths; they
  are ignored by git and loaded from an explicit local asset directory.
- `pyproject.toml` metadata expanded for PyPI/GitHub discoverability.

### Notes

- Target-specific constants, offsets and pinned hashes are for the KL8
  (H353HJ) stock build `KL8-H353HJ-U-IN-260701V1726`.
- Vendor binaries and stock firmware are not distributed and remain subject to
  their owners' terms.
