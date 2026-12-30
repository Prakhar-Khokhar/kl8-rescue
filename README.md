# KL8 Rescue

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Runtime: pyserial](https://img.shields.io/badge/runtime-pyserial%203.5%2B-informational)](requirements.txt)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](#requirements)

Standalone CLI + TUI recovery console for the **Tecno KL8** (MediaTek MT6835 /
Dimensity 6300, UFS storage), built around the stock firmware package. It
combines the BROM/preloader chain, the DA2 SLA bypass, scatter-aware flashing,
READ-FLASH verification and offline safety checks into one tool.

The only things you supply at runtime are:

1. the **stock firmware directory** (`KL8-H353HJ-U-IN-260701V1726` or an
   equivalent package with the same layout); and
2. the three **local vendor binaries** `da1.bin`, `da2.bin` and `v5_auth`
   (not distributed in this repository; see [Local vendor assets](#local-vendor-assets)).

The exploit stage 1/stage 2 shellcode is embedded in `kl8rescue/constants.py`
and ships with the source under the MIT license.

> Scope: this build is pinned to the KL8 stock DA2 and firmware layout. The
> architecture is deliberately split so another MT6835 device can be added by
> replacing assets/constants/exploit offsets; see [docs/PORTING.md](docs/PORTING.md).

---

## Highlights

- **One-handle unlock chain:** preloader/BROM -> handshake -> `SEND_AUTH` ->
  DA1 -> stock DA2 -> `SECURITY-SET-FLASH-POLICY` overflow -> block-A handlers
  -> probe with `DA.SLA == ENABLED`.
- **Scatter-aware flash planner:** named presets (`preloader`, `vbmeta`,
  `bootchain`, `full`, `all`) or individual partition names, with `--dry-run`
  prechecks that never touch the device.
- **Fail-closed safety gates:** wrapped preloader substitution, AVB0 vbmeta
  validation, partition-table and logical-unit bounds checks, sparse-to-raw
  validation, and hard exclusion of `efuse` / `seccfg` from every write path.
- **Recovery tooling:** READ-FLASH verify with resume, partition dumps,
  `expdb` dump + offline log decoder, raw/wrapped preloader and vbmeta checks.
- **Two front ends:** a scriptable CLI and a zero-dependency ANSI/`msvcrt`
  TUI that keeps one live session across actions.
- **Offline verification:** synthetic unit tests, CLI selftest, and optional
  Unicorn simulations that prove the DA2 overflow and block-A install before
  anything is sent to hardware.

---

## Local vendor assets

The three vendor binaries are **not** in this repository. The source tree and
GitHub releases contain no proprietary firmware, dumps or auth blobs.

| Asset | Size (bytes) | Required SHA-256 |
|---|---|---|
| `kl8rescue/assets/da1.bin` | 473,936 | `f659304114a4f73dc585128c8f7bb887cc7f60beefd7483434c21179e669bb06` |
| `kl8rescue/assets/da2.bin` | 405,820 | `5a13cd978dfea00ec8c6bd95ecbdad1c9bf734a1083dd6903bc1c0c50774164c` |
| `kl8rescue/assets/v5_auth` | 2,272 | `77f94383be2698f2a17a3ec4b4d16a28afc0666e56df646e4f7cc9d396566a32` |
| stage 1 shellcode (embedded in `constants.py`) | 48 | `23ed3318bfaede86ef26eff0f174a49e2f41bbfff516a9191b76928b99a84bfb` |
| stage 2 shellcode (embedded in `constants.py`) | 28 | `9f80dbe1a577304fe631d98f0d60e3a6bc5240cc31046094fcb2ef7bd3c3c6d9` |

Hashes are checked on `unlock`, `preflight`, `selftest` and `assets status`; a
mismatch fails closed before any port is opened. Keep copies from your own
stock firmware/recovery package. For a different DA build, follow
[docs/PORTING.md](docs/PORTING.md) instead of overriding the check.

```console
# import once, then confirm
python -m kl8rescue assets import --da1 <path>/da1.bin --da2 <path>/da2.bin --auth <path>/v5_auth
python -m kl8rescue assets status
```

`kl8rescue assets` prints the exact path of each file and the expected hash.
To keep vendor files outside the checkout, set `KL8RESCUE_ASSETS_DIR` to a
directory containing the three files. Full details:
[kl8rescue/assets/README.md](kl8rescue/assets/README.md).

---

## Requirements

- Python **3.10+** (developed and tested on 3.12).
- `pyserial>=3.5` (the only runtime dependency; everything else is stdlib).
- Optional dev extras: `unicorn>=2.0` for `tests/sim/`; `capstone` only if you
  are re-deriving the shellcode.
- A USB data cable and a Windows/Linux/macOS host with serial port access.

### Install from a clone

```console
git clone https://github.com/Prakhar-Khokhar/kl8-rescue.git
cd kl8-rescue
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

For the optional Unicorn/capstone development tools:

```console
python -m pip install -e ".[dev]"
```

This installs the `kl8rescue` console command. You can also run everything
from the project root with `python -m kl8rescue` using any Python 3.10+ that
has `pyserial` installed.

> Non-editable wheel installs do not bundle vendor binaries. Set
> `KL8RESCUE_ASSETS_DIR` to a directory with `da1.bin`, `da2.bin` and
> `v5_auth`, or use an editable install and place the files in
> `kl8rescue/assets/`.

---

## Quick start

```console
# 1. local vendor binaries
python -m kl8rescue assets status

# 2. stock firmware directory (extracted stock package)
python -m kl8rescue setup --firmware "<stock-firmware-dir>"

# 3. offline validation; never opens a serial port
python -m kl8rescue preflight
python -m kl8rescue selftest

# 4. device flow
python -m kl8rescue ports                   # list serial ports / MTK endpoints
python -m kl8rescue unlock --wait 300       # power off device, then connect USB
python -m kl8rescue probe                   # attach to already-exploited DA2
python -m kl8rescue flash vbmeta --dry-run  # build plan + static precheck
python -m kl8rescue flash vbmeta --verify --reboot
```

Global options go **before** the subcommand:

```console
python -m kl8rescue --work-dir D:\kl8work --firmware "<stock-firmware-dir>" --verbose unlock
```

Persisted settings (`setup`, TUI) live in `<work>/config.json`. The work
directory defaults to `KL8-Rescue/work` and can be overridden with
`--work-dir` or `KL8RESCUE_HOME`:

```text
work/
  config.json          firmware dir, preferred port, wait, flash chunk, auth override
  logs/kl8rescue-*.log every run (milestones to console, protocol detail with --verbose)
  raw/                 cached unsparsed images (super.raw, tranfs.raw, userdata.raw)
  dumps/               READ-FLASH dumps and verify readbacks
  state/               hwinfo.xml, partition_table.xml, preflight.txt
```

`work/` is ignored by git and is never uploaded.

---

## CLI commands

| Command | What it does |
|---|---|
| `tui` (default with no subcommand) | Interactive menu: setup, preflight, bring-up, recovery quick actions, flash, verify, dump, offline tools. |
| `assets [status\|import]` | Show local asset paths/sizes/hashes, or verify and copy user-supplied `da1.bin`, `da2.bin`, `v5_auth`. |
| `setup` | Save firmware dir / preferred port / wait / flash chunk / auth override into `config.json`. |
| `ports` | Enumerate serial ports and classify MediaTek preloader/BROM/DA endpoints. |
| `preflight` | Offline check: local asset hashes, `flash.xml`, scatter parse, wrapped/raw preloader, vbmeta set, image bounds, sparse expansions, raw-cache disk space. Never opens a port. |
| `selftest` | Offline synthetic checks (sparse round-trip, AVB valid/flags=3/bad hash, wrapped/raw preloader, expdb clustering, exploit artifacts) plus asset hashes and preflight if configured/available. |
| `unlock` | Full single-handle chain: wait for preloader `0E8D:2000` or BROM `0E8D:0003` -> handshake -> `SEND_AUTH v5_auth` -> `SEND_DA da1.bin @0x02000000` -> `JUMP_DA` -> DA1 init -> `BOOT-TO` stock DA2 @`0x40000000` -> SLA overflow -> block A handlers -> probe (`DA.SLA` must be `ENABLED`). |
| `probe` | Unlock or `--attach` to an already exploited DA2; runs GET-HW-INFO, READ-PARTITION-TABLE, GET-SYS-PROPERTY DA.SLA. |
| `partitions` | Print the live partition table, or `--cached` from `work/state/partition_table.xml`. |
| `flash ITEMS...` | Flash stock images by preset or partition name. `--dry-run` builds and static-checks the plan without touching the device; `--verify`, `--verify-resume`, `--force-vbmeta`, `--reboot` available. |
| `flash-file PART FILE` | Flash an arbitrary local file to one scatter partition (same safety gates; sparse input expanded; preloader must be a valid `UFS_BOOT` wrapper; vbmeta must pass AVB check unless `--force-vbmeta`). |
| `verify ITEMS...` | READ-FLASH read-back compare against the stock images (same environment as flash; supports `--resume PART=OFFSET`). |
| `dump PART` | Dump a partition or `--offset/--length` range via READ-FLASH (atomic `.part` -> final, SHA-256). |
| `dump-expdb` | Dump `expdb` and decode printable log clusters into `work/dumps/expdb.decoded.txt`. |
| `expdb-decode FILE` | Offline: cluster printable runs from an expdb dump (useful for AVB/LK failure lines). |
| `vbmeta-check FILE` | Offline AVB0 check: magic/version/algorithm, auth/aux bounds, self-hash, flags. PASS only for valid flags=0; anything else exits 1. |
| `preloader-check FILE` | Offline check: validates `UFS_BOOT` wrapper (magic, payload offset, payload `MMM\x01`), or reports a raw preloader payload. |
| `reboot` | Unlock/attach and send `CMD:REBOOT IMMEDIATE`. |
| `logs` | List recent run logs and tail the latest (`--tail N`). |

### Flash presets

| Preset | Partitions |
|---|---|
| `preloader` | `preloader`, `preloader_backup` (both automatically substituted with the validated wrapped image) |
| `vbmeta` | `vbmeta_a`, `vbmeta_system_a`, `vbmeta_vendor_a` |
| `bootchain` | `vbmeta` set + `boot_a`, `vendor_boot_a`, `init_boot_a`, `dtbo_a` |
| `full` | `@all-downloadable-except=userdata` (keeps data) |
| `all` | all downloadable UFS partitions (includes `userdata`; `efuse` and `seccfg` are always excluded and refused if named explicitly) |

You can also pass partition names directly (`flash boot_a lk_a`). Names are
case-insensitive, results keep scatter order, and duplicates are dropped.

Example dry runs:

```console
python -m kl8rescue --firmware "<stock-firmware-dir>" flash vbmeta --dry-run
python -m kl8rescue --firmware "<stock-firmware-dir>" flash preloader --dry-run
python -m kl8rescue --firmware "<stock-firmware-dir>" flash bootchain --dry-run
```

A real `flash` run does sparse -> raw expansion first (about 13.5 GiB free
needed in `work/raw` for stock `super`, `tranfs`, `userdata`; cached across
runs and keyed on source path/size/mtime), then unlocks and flashes. Each
partition is written in <=64 MiB `WRITE-FLASH` segments, 64 KiB chunks, with
zero padding to 512 bytes; `--verify` reads back and compares every byte.

### Attach mode

`--attach` on device commands skips the unlock chain and opens an existing
exploited DA2 on `--port` (or auto-detected `0E8D:2001`). It is cautious on
purpose: PID `0x0003` is shared between BROM and DA2-over-USB, so no command
bytes are sent until the port opens and the block-A probe succeeds. Only use
it right after an interrupted run where the DA2 was already exploited; if in
doubt, power-cycle and run `unlock`.

---

## TUI

`python -m kl8rescue` (or `kl8rescue tui`) opens a menu built on ANSI escapes
and `msvcrt`/`termios` (no extra dependency). Arrow keys or number keys move,
Enter selects, Esc goes back.

Main menu: setup firmware, preflight, bring up DA, probe/partitions, recovery
quick actions (preloader / vbmeta / boot chain), flash stock images, flash
custom file, verify readback, dump partition, dump + decode expdb, offline
tools (vbmeta / preloader / expdb), reboot DA, selftest, view log, exit.

The TUI keeps one `Kl8Session` alive across actions, so bring-up is done once
per connection; each write action shows the plan and asks for confirmation
before touching the device.

---

## Safety model

- **Local asset hash gate.** `unlock`, `preflight`, `selftest` and
  `assets status` verify `da1.bin`, `da2.bin` and `v5_auth` against their
  pinned SHA-256. Missing or mismatched files stop before any serial I/O.
- **Wrapped preloader only.** The scatter references the raw preloader
  (`preloader_kl8_h353.bin`); writing it raw to `UFS-LUA0/LUA1` prevents boot.
  The planner substitutes `preloader_ufs.img` (falling back to `preloader.img`,
  `preloader_emmc.img`), validates `UFS_BOOT` header + payload magic + bounds,
  and `flash_entries()` re-validates before every write. No wrapped image = no
  write.
- **vbmeta gate.** Before writing any `vbmeta*` entry the AVB0 self-hash and
  flags are checked. Stock passes; the `flags=3` patched image fails and is
  refused unless `--force-vbmeta` is passed explicitly.
- **Fail closed against the device.** Before the first `WRITE-FLASH`: static
  entry checks, then READ-PARTITION-TABLE name/start/size match, then
  UFS logical-unit bounds from GET-HW-INFO. Any mismatch stops the run.
- **Sparse safety.** Any downloadable sparse image is expanded to raw in
  `work/raw` (validated `.part` -> atomic replace; chunk/block/expanded sizes
  checked) because this DA2 rejects sparse containers on `WRITE-FLASH`.
- **Never touched:** `efuse`, `seccfg` (excluded from `all`/`full` expansion,
  explicit selection and single-file flash by `NEVER_WRITE_PARTITIONS`),
  `CMD:CAN-HIGHER-USB-SPEED`, `CM_Request_Device_Eject`. Ports are closed with
  `cancel_read/cancel_write/close` in a worker thread.
- **One process per port.** Close other MTK tools (SP Flash Tool, mtkclient)
  before running. A failed unlock can leave the device in an unknown state:
  power-cycle before retrying.
- **READ-FLASH verify** streams a byte compare and saves readbacks up to
  64 MiB under `work/dumps/readback_<part>.bin`.

---

## Repository layout

```text
kl8-rescue/
├─ kl8rescue/              # importable package + CLI/TUI implementation
│  ├─ assets/              # local vendor binaries go here (gitignored)
│  ├─ asset_io.py          # asset status, hash checks, safe import
│  ├─ constants.py         # target identity, hashes, shellcode, offsets
│  └─ ...                  # protocol, planner, checks, session, CLI, TUI
├─ docs/                   # usage, architecture, protocol, playbook, porting
├─ tests/                  # offline unit tests + Unicorn simulations
├─ .github/workflows/ci.yml
├─ pyproject.toml
├─ CONTRIBUTING.md
├─ SECURITY.md
└─ CHANGELOG.md
```

---

## Tests and CI

```console
python -m compileall -q kl8rescue tests
python -m unittest discover -s tests -v          # offline tests, no device needed
python -m kl8rescue selftest                     # same core checks via CLI
```

Tests that need the stock firmware or the known patched vbmeta skip
automatically when absent. Point them at local files with:

| Variable | Used for |
|---|---|
| `KL8_TEST_FIRMWARE` | Stock firmware directory (enables stock hash/preflight/dry-run tests). |
| `KL8_TEST_PATCHED_VBMETA` | Optional known-bad flags=3 vbmeta sample. |
| `KL8RESCUE_ASSETS_DIR` | Optional out-of-tree directory for `da1.bin`, `da2.bin`, `v5_auth`. |

With no `kl8rescue/assets/` binaries present, `selftest` reports the asset
check as skipped and all synthetic checks still run; CI is green on a fresh
clone without vendor files. The optional Unicorn simulations in `tests/sim/`
prove the DA2 overflow and block-A install against your local `da2.bin` (see
[tests/sim/README.md](tests/sim/README.md)).

CI runs the compile check, unit tests, CLI selftest and `--help` on Windows
and Linux with Python 3.10 and 3.12 (see `.github/workflows/ci.yml`).

---

## Documentation

| File | Contents |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Walkthroughs for CLI and TUI flows, recovery scenarios, troubleshooting. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, data flow, state/work-dir layout, extension points. |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | BROM commands, preloader->BROM sequence, DA XML framing, exploit wire format and addresses, preloader wrapper layout, AVB check. |
| [docs/RECOVERY_PLAYBOOK.md](docs/RECOVERY_PLAYBOOK.md) | Device-state triage and the end-to-end near-brick recovery playbook that this tool automates. |
| [docs/PORTING.md](docs/PORTING.md) | Step-by-step port to another Transsion MT6835 or other-brand MT6835, and what does not carry over. |
| [docs/SPFLASHTOOL_NOTES.md](docs/SPFLASHTOOL_NOTES.md) | What was learned from the stock SP Flash Tool package (`flash.xml`, `DA_BR.bin`, scatter checksums, wrapped preloader, sparse images, console invocation). |
| [kl8rescue/assets/README.md](kl8rescue/assets/README.md) | Getting, importing and verifying the local vendor binaries. |
| [tests/sim/README.md](tests/sim/README.md) | Running the Unicorn verification harnesses. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, asset policy, test expectations, PR process. |
| [SECURITY.md](SECURITY.md) | Reporting safety-gate bypasses and handling device data. |
| [CHANGELOG.md](CHANGELOG.md) | Release notes. |

---

## Contributing

Issues and pull requests are welcome: bug reports, docs fixes, test fixtures,
packaging improvements, and port reports for other MT6835 builds. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) first.

The most useful contributions are usually:

- reproducible bug reports with the exact command, log excerpt and synthetic
  or redacted data;
- new synthetic fixtures for `tests/test_offline.py`;
- a port under `docs/PORTING.md` once the new DA2 exploit has been proven in
  `tests/sim/`;
- improvements to the TUI, docs or error messages that keep the fail-closed
  gates intact.

**Do not attach vendor binaries, stock firmware images, full dumps, auth
blobs, IMEI/serial numbers or personal paths to issues or pull requests.**

---

## Credits and lineage

- BROM protocol and handshake style follow the public mtkclient reference.
- The DA2 heap-overflow class (`fp_read_host_file` length wrap -> free-list/DCP
  hijack) follows the heapbait / "heap-b8" technique (Chimera Tool team
  origin; Shomy & R0rt1z2 writeup/implementation). The KL8 offsets, shellcode
  and block-A install path here were derived specifically for this DA2 build.
- The recovery sequence was verified against one KL8 (H353HJ) running
  `KL8-H353HJ-U-IN-260701V1726`.

---

## Scope and license

This is an independent community project, not affiliated with or endorsed by
Tecno, Transsion or MediaTek. Product names and firmware identifiers belong to
their respective owners.

The tool writes to UFS storage and can leave a device unbootable if used with
the wrong files, wrong firmware or an interrupted connection. Use it on
hardware you own or are authorized to service, keep backups, and read
[docs/RECOVERY_PLAYBOOK.md](docs/RECOVERY_PLAYBOOK.md) before flashing.

Source code and documentation are released under the [MIT License](LICENSE);
see [NOTICE](NOTICE) for the vendor-binary scope. Vendor binaries (`da1.bin`,
`da2.bin`, `v5_auth`), stock firmware packages and device dumps are **not**
part of this repository and are not licensed here.
