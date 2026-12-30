# KL8 Rescue Usage Guide

Everything here runs from the `kl8-rescue` project root after installing
dependencies (see `README.md`):

```
cd kl8-rescue
python -m kl8rescue --help
```

Use any Python 3.10+ that has `pyserial` installed. `python -m pip install -e .`
additionally installs the `kl8rescue` console command.

---

## 1. First setup

### Local vendor assets

The three vendor binaries (`da1.bin`, `da2.bin`, `v5_auth`) are not shipped
with the repository. Import copies from your own stock package once, or set
`KL8RESCUE_ASSETS_DIR` to an out-of-tree directory:

```
python -m kl8rescue assets import --da1 <path>/da1.bin --da2 <path>/da2.bin --auth <path>/v5_auth
python -m kl8rescue assets status
```

`assets status` prints each resolved path, size, actual SHA-256 and expected
SHA-256. `unlock`, `preflight` and `selftest` refuse missing or mismatched
files. See `kl8rescue/assets/README.md` for details.

### Firmware directory

```
python -m kl8rescue setup --firmware "<path-to-stock-firmware>"
python -m kl8rescue preflight
```

`setup` writes `work/config.json`:

| Key | Meaning |
|---|---|
| `firmware` | Stock firmware directory (scatter, images, `download_agent\flash.xml`). |
| `port` | Preferred DA COM port; empty = auto-detect. |
| `wait` | Default seconds to wait for preloader/BROM (120). |
| `flash_chunk` | `WRITE-FLASH` chunk cap (default `0x10000`). |
| `auth_file` | Optional auth blob override; empty = local `v5_auth`. |

Options: `--port COM5`, `--clear-port`, `--wait 300`, `--flash-chunk 0x8000`,
`--auth-file <path>` (empty string resets).

Global options go **before** the subcommand and override config for that run
only: `--work-dir`, `--firmware`, `--port`, `--verbose`.
`--verbose` prints protocol detail (`vlog` lines) to the console; those lines
are always written to the run log.

`preflight` is fully offline and never opens a COM port. It verifies:

- local asset hashes (`da1.bin`, `da2.bin`, `v5_auth`) and embedded shellcode;
- `download_agent\flash.xml` project prefix (`kl8_h353`) and fields;
- scatter parse count, UFS entries, downloadable entries;
- wrapped preloader present and valid, raw preloader hash comparison;
- all stock `vbmeta*` images pass AVB0 self-hash with `flags=0`;
- image existence and partition bounds for downloadable entries;
- sparse images that would expand and the `work/raw` disk space needed;
- writes the report to `work/state/preflight.txt`.

Exit codes: `0` pass, `1` any FAIL (with a concise reason list), `130`
interrupted.

Expected output on stock firmware: 154 scatter entries, 77 UFS, 29
downloadable UFS; wrapped preloader `preloader_ufs.img` 401,332 bytes with
payload matching the raw preloader; sparse expansion for `super`, `tranfs`,
`userdata` (~13.2 GiB raw cache).

---

## 2. Device bring-up

Power the device **off** (hold Power 10–15 s if needed) and unplug USB.
Then:

```
python -m kl8rescue unlock --wait 300
```

`unlock` waits for `0E8D:2000` (preloader) or `0E8D:0003` (BROM), performs
the preloader→BROM reset if needed, runs handshake → auth → DA1 → DA2 →
exploit → probe. The log prints each milestone. Success ends with:

```
unlock: DA2 is up with SLA enabled
```

Options:

| Option | Effect |
|---|---|
| `--wait SECONDS` | Override wait timeout. |
| `--no-recover` | Require BROM already present; skip the preloader watchdog reset. Use when the phone is already in BROM. |
| `--no-probe` | Skip the post-exploit GET-HW-INFO / partition table / `DA.SLA` probe. |
| `--port COMx` | Stored on the session; `unlock` still auto-detects the preloader/BROM handle. |

`probe` re-checks an open session (unlocks first unless `--attach`):

```
python -m kl8rescue probe --attach --port COM5
```

`--attach` skips the chain and expects an already-exploited DA2. Because
`0E8D:0003` is shared between BROM and DA2-over-USB, attach sends nothing
until the block-A probe answers. Use it only right after an interrupted run;
if the probe fails, power-cycle and run `unlock` again.

`partitions` prints the live partition table (`--attach` supported) or the
cached one with `--cached` (no device).

`ports` lists serial ports and labels any MediaTek endpoints found.

---

## 3. Flashing stock images

Always dry-run first:

```
python -m kl8rescue flash preloader --dry-run
python -m kl8rescue flash vbmeta --dry-run
python -m kl8rescue flash bootchain --dry-run
```

Dry-run behavior:

- builds the plan from the scatter, applies the wrapped-preloader override
  for `preloader`/`preloader_backup`;
- does **not** expand sparse images (no multi-GiB writes); it logs which
  images would expand on a real run;
- runs `precheck_entries` (static bounds, wrapped-preloader check, AVB0
  check) and exits `1` if a real run would refuse.

Then, with the device connected and unlocked:

```
python -m kl8rescue unlock --wait 300
# unlock exits and closes the port; flash re-runs the chain by default
python -m kl8rescue flash vbmeta --verify --reboot
```

If you want to reuse an already-exploited DA2 instead of re-running the
chain, add `--attach --port COMx` to the `flash` / `verify` / `dump` /
`reboot` commands.

### Presets

| Preset | Expansion |
|---|---|
| `preloader` | `preloader`, `preloader_backup` |
| `vbmeta` | `vbmeta_a`, `vbmeta_system_a`, `vbmeta_vendor_a` |
| `bootchain` | `vbmeta_a`, `vbmeta_system_a`, `vbmeta_vendor_a`, `boot_a`, `vendor_boot_a`, `init_boot_a`, `dtbo_a` |
| `full` | `@all-downloadable-except=userdata` |
| `all` | `all` downloadable UFS partitions (includes `userdata`; `efuse` and `seccfg` are always excluded) |

You can mix presets and names (`flash vbmeta boot_a`), comma-separated
tokens (`flash vbmeta_a,userdata`), or the exception token
`@all-downloadable-except=userdata`. Names are case-insensitive, resolved in
scatter order, and de-duplicated. Non-downloadable partitions (file `NONE`)
are rejected.

`efuse` and `seccfg` are excluded from `download_entries()` and from every
preset (`all` resolves to the remaining 28 downloadable UFS partitions on
stock). Asking for them explicitly — `flash efuse` or `flash-file efuse ...`
— fails with `partition 'efuse' is never written by kl8rescue`, and
`validate_flash_entry`/`precheck_entries` reject those names as a second
line of defense.

### Real-run sequence

1. Build plan; apply wrapped preloader override; expand sparse images to
   `work/raw/<name>.raw` (validated cache; first run writes ~13.2 GiB).
2. Unlock chain (or attach).
3. `precheck_entries` again (fail closed).
4. `READ-PARTITION-TABLE` → non-empty required.
5. `GET-HW-INFO` → `lua0..3_size` bounds for `UFS-LUA*` regions.
6. For each entry in `UFS-LUA2`: partition exists, DA start == scatter
   offset, `fsize <= DA partition size`.
7. For each entry: write in ≤64 MiB segments, 64 KiB chunks, 512-byte zero
   padding at the tail. Stop on first failure.
8. With `--verify`: READ-FLASH readback + byte compare (first 64 MiB saved
   to `work/dumps/readback_<part>.bin`).
9. With `--reboot`: `CMD:REBOOT IMMEDIATE` after success.

`--verify-resume PART=OFFSET,...` (flash) and `--resume PART=OFFSET,...`
(verify) continue a verify part-way through a partition. Offsets must be
`0x1000`-aligned.

`--force-vbmeta` allows writing a `vbmeta*` image that fails the AVB0
self-hash/flags check. Without it the write is refused before any device
I/O.

### Preset labels in the plan

Each plan line looks like:

```
77 preloader  UFS-LUA0  off=0x0000000000 size=0x0000100000 file=preloader_ufs.img fsize=0x61fb4 upload=0x62000
```

A preloader override is logged just before the plan:

```
preloader override preloader: preloader_kl8_h353.bin -> preloader_ufs.img (wrapped 0x61fb4, payload 0x60fb4)
```

---

## 4. Custom single-file flash

```
# dry run an arbitrary image to a scatter partition
python -m kl8rescue flash-file vbmeta_a "<path-to-patched>\vbmeta.img" --dry-run
```

Expected result for the known flags=3 patched vbmeta: exit code 1 with:

```
REFUSED: vbmeta_a: vbmeta check FAILED (flags 0x3: ... self-hash mismatch ...); refusing to write (use --force-vbmeta to override)
flash-file: dry run; nothing written (static precheck FAIL, a real run would refuse)
```

Stock `vbmeta.img` passes and exits 0.

`flash-file` rules:

- Partition must exist in the scatter for the selected storage (default
  `ufs`).
- Sparse input is expanded through the same cache as `flash`.
- `preloader` / `preloader_backup` inputs must already be a valid
  `UFS_BOOT` wrapper; raw preloader files are refused even with
  `--force-vbmeta`.
- `vbmeta*` inputs must pass the AVB0 check unless `--force-vbmeta`.
- `--wait`, `--port`, `--attach`, `--verify`, `--reboot` work as with
  `flash`.

Examples:

```
python -m kl8rescue flash-file vbmeta_a "E:\...\stock\vbmeta.img"
python -m kl8rescue flash-file boot_a "E:\...\port\boot.img" --verify
python -m kl8rescue flash-file preloader "E:\...\stock\preloader_ufs.img"
```

Never pass the raw `preloader_kl8_h353.bin` — the tool will refuse it.

---

## 5. Verify, dump, expdb

### Verify

```
python -m kl8rescue verify vbmeta
python -m kl8rescue verify boot_a --resume boot_a=0x100000 --attach --port COM5
```

`verify` prepares the same entries as `flash` (including sparse expansion
and preloader override) and compares READ-FLASH data against them. Presets
and partition names work as in `flash`. `verify` requires downloadables with
files; `NONE` entries are rejected by selection.

### Dump

```
python -m kl8rescue dump expdb
python -m kl8rescue dump vbmeta_a --length 0x3000 --out work\dumps\vbmeta_a.bin
python -m kl8rescue dump boot_a --offset 0x100000 --length 0x100000
```

`dump` resolves the partition from the DA partition table, defaults to region
`UFS-LUA2`, full partition length when `--length 0`, and output
`work/dumps/<partition>_<offset>_<length>.bin`. Writes are atomic; SHA-256 is
logged.

### expdb

```
python -m kl8rescue dump-expdb
```

Dumps `expdb` (128 MiB, a few minutes over USB) to
`work/dumps/expdb.bin` and decodes it to `work/dumps/expdb.decoded.txt`.
`--out` and `--decode-out` override paths; `--partition` changes the source
partition name.

Decode an existing dump offline:

```
python -m kl8rescue expdb-decode work\dumps\expdb.bin
python -m kl8rescue expdb-decode work\dumps\expdb.bin --out work\dumps\expdb.txt
```

On the reference 128 MiB dump the decode takes about 16 s and reports runs,
clusters, printable bytes, and marker counts (`lk`, `boot`, `ufs`, `dram`,
`panic`, `drm`, `wdt`, `kedump`, `sla`, `avb`, `vbmeta`, `verity`). See
`docs/RECOVERY_PLAYBOOK.md` for reading the output.

---

## 6. Offline check commands

```
python -m kl8rescue vbmeta-check "E:\...\stock\vbmeta.img"
python -m kl8rescue vbmeta-check "<path-to-patched>\vbmeta.img"
python -m kl8rescue preloader-check "E:\...\stock\preloader_ufs.img"
python -m kl8rescue preloader-check "E:\...\stock\preloader_kl8_h353.bin"
```

`vbmeta-check` prints magic, version, algorithm, auth/aux sizes, rollback
index, flags with names, stored vs computed self-hash, optional range note,
and `RESULT: PASS` / `FAIL`. Exit code 0 only for a structurally valid image
with `flags=0` and matching hash.

`preloader-check` reports a valid `UFS_BOOT` wrapper (magic, payload offset,
payload size, payload hash, `brlyt`, `MMM\x01`) with PASS/exit 0, or a raw
payload (`wrapped: False`) with PASS/exit 0 — the raw check is informational
("this file is a raw preloader, not a wrapper"). A non-MTK file fails.

### Logs

```
python -m kl8rescue logs --tail 40
```

Lists the 10 most recent run logs and tails the latest. Each command run
creates `work/logs/kl8rescue-YYYYmmdd-HHMMSS.log`. The closing line records
the exit code and log path.

---

## 7. Interactive TUI

```
python -m kl8rescue
# or
python -m kl8rescue tui
```

Keys: Up/Down or number keys to move, Enter to select, Esc to go back.

Main menu:

1. Setup firmware folder
2. Preflight firmware
3. Bring up DA (unlock + exploit + probe)
4. Probe DA / show partitions
5. Recovery quick actions (preloader / vbmeta / boot chain)
6. Flash stock images
7. Flash custom file
8. Verify readback
9. Dump region / partition
10. Dump + decode expdb
11. Offline tools (vbmeta / preloader / expdb)
12. Reboot DA
13. Selftest
14. View log
15. Exit

One `Kl8Session` stays open across actions; actions that need the device show
their plan and ask for confirmation. When no session is open, device actions
offer: unlock from power-off, attach to an already-exploited DA2, or cancel.
The banner shows firmware path, session state (`offline` or
`LIVE (<via>: <port>)`), and work directory.

---

## 8. Recovery scenarios (quick recipes)

| Scenario | Commands |
|---|---|
| Red-state loop, `0E8D:2000` appears and drops | `unlock --wait 600` → `flash preloader --verify --reboot` |
| Boot chain broken after a port vbmeta (flags=3) | `unlock` → `flash vbmeta --verify --reboot` |
| Port kernel/recovery needs reflash | `flash bootchain --verify` |
| Stock restore keeping data | `flash full --verify --reboot` (all downloadable UFS partitions except `userdata`, including wrapped `preloader`/`preloader_backup`, `vbmeta*`, boot chain and `super`/`tranfs`; sparse cache required) |
| Full stock restore including userdata | `flash all --verify --reboot` |
| Device already exploited, verify a partition | `verify vbmeta --attach --port COM5` |
| Dump logs to find why LK halts | `dump-expdb`, then inspect `work/dumps/expdb.decoded.txt` |

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `unlock: no BROM endpoint appeared` | Device not powered off or USB not connected during wait. Power off fully, start `unlock`, then plug in. Try `--wait 600`. |
| `unlock: unexpected BROM HW code` | The endpoint is not an MT6835 BROM (or the preloader didn't reset into BROM). Power-cycle and retry; check that another tool isn't holding the port. |
| `SEND_AUTH rejected` | Wrong auth blob or the device is in an unexpected state. Use the local `v5_auth` asset (`--auth-file ""` in setup resets). Power-cycle. |
| `attach: probe failed` | The port is BROM (same PID `0x0003`) or a non-exploited DA2. Power-cycle and run `unlock`. |
| Port open fails with permission error | Another process (SP Flash Tool, mtkclient, a serial terminal) holds the port, or a previous failed run left the device in a bad USB state. Close other tools; power-cycle. |
| `REFUSED: ... preloader image is not a valid UFS_BOOT wrapper` | The firmware folder lacks `preloader_ufs.img` / `preloader.img` / `preloader_emmc.img`, or you passed a raw file to `flash-file`. Supply the wrapped stock image. |
| `REFUSED: ... vbmeta check FAILED` | You are trying to write a patched flags=3 / bad-hash vbmeta. Use stock, a properly re-signed image, or `--force-vbmeta` if you accept the boot consequences. |
| `flash: DA partition table is empty/unavailable` | Probe failed or the DA2 is not really block-A enabled. Power-cycle, `unlock`, confirm `DA.SLA: ENABLED`. |
| `flash: scatter offset ... != DA start` | Firmware scatter does not match the device's live partition table. Do not force; use the matching firmware package. |
| Sparse expansion errors (`truncated`, size mismatch) | Corrupt `super.img`/`tranfs.img`/`userdata.img`. Re-copy the stock firmware; cached `.raw` will be rebuilt if its sidecar no longer matches. |
| `preflight` disk space FAIL | Free space under `work/raw` (~13.2 GiB needed on first real flash), or point `--work-dir` at another drive. |
| Unlock interrupted | Device state unknown. Power off 10–15 s, replug, rerun `unlock`. Do not run `probe` or `ports` matchers against the live DA2. |

Never run two tools on the same COM port. Never write `efuse` or `seccfg`.
Never write the raw preloader. Complete recovery reference:
`docs/RECOVERY_PLAYBOOK.md`.
