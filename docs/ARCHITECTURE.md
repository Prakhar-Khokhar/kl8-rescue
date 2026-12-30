# KL8 Rescue Architecture

`kl8rescue` is a standard-library Python package with one runtime dependency
(`pyserial`). It is deliberately split into small modules so that:

- a future port to another MT6835 device only replaces assets, constants,
  the exploit module and the target checks;
- the wire protocol, flashing engine and safety gates can be exercised
  offline (`selftest`, `tests/test_offline.py`, `tests/sim/`);
- the CLI and the TUI are thin front ends over the same `ops.py` functions.

```
                 +-----------+       +-----------+
                 |  cli.py   |       |   tui.py  |
                 +-----+-----+       +-----+-----+
                       \                 /
                        v               v
                        +------- ops.py -------+
                        |  preflight, plans,    |
                        |  run_flash, reports,  |
                        |  selftest             |
                        +----+----+----+----+---+
                             |    |    |    |
             +---------------+    |    |    +----------------+
             v                    v    v                     v
       +-----------+        +-----------+        +---------------------+
       | scatter.py|        | checks.py |        |      session.py     |
       | unsparse  |        | vbmeta,   |        |  Kl8Session (unlock |
       | selection |        | preloader,|        |  / attach / probe)  |
       | prep      |        | expdb     |        +----------+----------+
       +-----+-----+        +-----------+                   |
             |                                 +------------+------------+
             |                                 v                         v
             |                          +-------------+           +-------------+
             |                          |   brom.py   |           |    da.py    |
             |                          | serial,     |           | Da framing, |
             |                          | handshake,  |           | XML builders|
             |                          | BROM cmds   |           +------+------+
             |                          +------+------+                  |
             |                                 |                  +------+------+
             |                                 v                  v             v
             |                          +-------------+    +-----------+ +-----------+
             |                          |  ports.py   |    | exploit.py| | flash.py  |
             |                          | USB IDs     |    | SLA bypass| | W/R-FLASH |
             |                          +-------------+    +-----------+ +-----------+
             v
       +-----------+
       | config.py |  work dir, config.json, dirs
       | logger.py |  console + file logging
       | constants.py | everything target-specific
       +-----------+
```

---

## 1. Module map

| Module | Lines | Responsibility |
|---|---|---|
| `constants.py` | ~190 | Target identity, asset paths + pinned SHA-256, embedded stage1/stage2 shellcode, USB IDs, BROM/DA/exploit addresses, flash limits, scatter/scatter XML mapping, preloader candidates, presets. Everything device/build-specific lives here. |
| `asset_io.py` | ~130 | Local vendor asset helpers: `asset_status()` (paths, presence, size, hashes), `verify_assets()`, `import_assets()` (pre-verify + atomic copy), `file_sha256()`. Honors `KL8RESCUE_ASSETS_DIR` via `constants.ASSETS_DIR`. |
| `logger.py` | ~100 | Thread-safe logger. `log()` = milestone to console and file; `vlog()` = protocol detail (always to file, console only with `--verbose`); `mute()` suppresses console output during bulk work; `configure()` / `close_log()` at CLI start/end. ASCII-only output. |
| `config.py` | ~100 | `Config` object backed by `<work>/config.json`: `firmware`, `port`, `wait`, `flash_chunk`, `auth_file`. Directory helpers (`logs_dir`, `raw_dir`, `dumps_dir`, `state_dir`, `ensure_dirs`) and `resolve_work_dir()` (`--work-dir` > `KL8RESCUE_HOME` > `<project>/work`). |
| `ports.py` | ~86 | pyserial `list_ports` scan, MediaTek VID/PID classification, `find_device`, `wait_device`, `wait_device_gone`, `find_da_endpoint`. |
| `brom.py` | ~617 | Serial handle management (`open_serial_fast`, `safe_close` closing in a worker thread), byte I/O, `handshake`, BROM commands (`get_hw`, `get_target_config`, `read32`, `write32`, `send_auth`, `send_da`, `jump_da`), preloader→BROM sequence (`open_preloader`, `preloader_to_brom`, `wait_any_brom`), DA port discovery. |
| `da.py` | ~639 | DA XML protocol: `Da` class (framing, acks, upload/download, commands), XML builders (`xml_runtime_param`, `xml_boot_to`, `xml_get_hw_info`, `xml_read_partition_table`, `xml_get_sys_property`, `xml_write_flash`, `xml_read_flash`, ...), `da1_init`, `boot_da2`, `ack_initial_start`, `da2_request`, `da2_generic`, `parse_partition_table`, `get_field`. |
| `exploit.py` | ~343 | Loads/hash-checks embedded shellcode, builds the `0x41C` frame and `0x40` chunk, runs the overflow sequence (`run_exploit`), probes block A (`probe_block_a`), sends reboot (`reboot_da`). |
| `session.py` | ~252 | `Kl8Session`: asset verification, `unlock()` (full power-off→exploited DA2 chain), `attach()` (already-exploited DA2 + probe), `probe()`, session close. Holds the DA cache seeded from the probe. |
| `scatter.py` | ~340 | `ScatterEntry` dataclass, `parse_scatter`, storage filter, token selection (`select_entries`), static entry validation, wrapped preloader discovery/override, sparse cache path/validity, sparse expansion (`prepare_sparse_entry`, `expand_sparse_entries`), upload size helpers. `download_entries()` and `select_entries()` exclude `NEVER_WRITE_PARTITIONS` (`efuse`, `seccfg`), and `validate_flash_entry()` refuses them outright. |
| `unsparse.py` | ~259 | Android sparse v1 reader/writer: header parse, `sparse_expanded_size`, `unsparse()` with bounded chunk checks, atomic `.part` → final, `.json` sidecar metadata, progress callback. |
| `checks.py` | ~430 | Offline checks: AVB0 `check_vbmeta_bytes` / `check_vbmeta`, `format_vbmeta_report`; UFS wrapper `check_preloader_wrapped`, raw `check_preloader_raw`, `format_preloader_report`; expdb scanner `scan_expdb`, `decode_expdb` (clusters, markers, context output). |
| `flash.py` | ~547 | `precheck_entries` (static gates), `get_hw_info`, `get_pt_parts` (cached + persisted to `state/`), `hw_lu_sizes`, `flash_entries` (precheck → PT match → LU bounds → per-entry `write_flash_stream`), `verify_entries` (READ-FLASH compare, resume), `parse_verify_resume`, `dump_region`. |
| `ops.py` | ~690 | Shared operations: `preflight`, `build_flash_plan`, `prepare_single_file_entry`, `log_plan`, `run_flash`, `report_vbmeta`, `report_preloader`, `decode_expdb_file`, cached partition load, `dump_partition`, `selftest` (synthetic fixtures + optional preflight). |
| `cli.py` | ~650 | argparse setup, `cmd_*` handlers (including `assets status` / `assets import`), global option handling, exit codes. |
| `tui.py` | ~596 | ANSI menu TUI with `msvcrt` (Windows) / `termios` (POSIX) key reading. Holds one `Kl8Session`. |
| `__main__.py` | 8 | Calls `cli.main()`. |

Local vendor assets (not distributed in the repository; gitignored):

| Path | Contents |
|---|---|
| `kl8rescue/assets/da1.bin` | Stock DA1, sha256 `f6593041...` |
| `kl8rescue/assets/da2.bin` | Stock DA2, sha256 `5a13cd97...` |
| `kl8rescue/assets/v5_auth` | Working auth blob, sha256 `77f94383...` |

`constants.ASSETS_DIR` defaults to `kl8rescue/assets/` and can be redirected
with `KL8RESCUE_ASSETS_DIR`. The three files are imported from user-owned
stock firmware via `kl8rescue assets import` or copied manually; every
consumer verifies `ASSET_SHA256` and fails closed on missing/mismatched files.

---

## 2. Session lifecycle

`Kl8Session.unlock()` is the single-handle chain (no subprocesses, no port
re-opening):

1. `verify_bundled_assets()` — checks the three local asset hashes and
   validates the embedded shellcode (`load_exploit_artifacts`,
   `validate_exploit_artifacts`). Any missing/mismatched file aborts before
   opening a port.
2. Resolve auth path (`cfg.auth_file` if set, else local `v5_auth`).
3. `brom.wait_any_brom(wait)`:
   - waits for `0E8D:2000` (preloader) or `0E8D:0003` (BROM);
   - if preloader: handshake → poll USBDL register → arm USBDL → WDT reset
     → wait for BROM;
   - handshake with BROM, `get_hw()` must return `12 09 00 00` (MT6835);
   - `get_target_config()` is logged.
4. `send_auth(v5_auth)` → `send_da(da1.bin, 0x02000000)` → `jump_da`.
   The serial handle is wrapped in `Da`.
5. `da1_init()`: ack `CMD:START`, four setup commands.
6. `boot_da2(da, da2.bin)`: strip `0x100` trailer, `BOOT-TO` `0x40000000`,
   upload in `0x400` chunks; optionally consume a waiting `CMD:START`.
7. `run_exploit(da)`: send policy frame → `OK@0xffffffff` → `OK@0x0` →
   `0x40` chunk → `NO` → ack `CMD:END`.
8. If `auto_probe`: `probe()` → `probe_block_a()`:
   - `GET-HW-INFO` → `state/hwinfo.xml`, storage type (`UFS`/`EMMC`);
   - `READ-PARTITION-TABLE` → `state/partition_table.xml`, parsed parts;
   - `GET-SYS-PROPERTY DA.SLA` → must contain
     `<item key="DA.SLA">ENABLED</item>`;
   - seeds `session.cache["hw"]`, `cache["parts"]`, `cache["pt"]`.

Return `True` only when the chain completed **and** (if probing) the probe
was clean.

`Kl8Session.attach(port)` opens an already-exploited DA2 (`--port`, saved
port, or auto-detected `0E8D:2001`) and requires the same probe to succeed
before the session is considered live. No BROM bytes are written in attach
mode, because PID `0x0003` is shared with BROM.

Closing: `brom.safe_close(ser)` cancels pending reads/writes and closes the
handle in a worker thread (never `CM_Request_Device_Eject`).

---

## 3. Work directory layout

```
work/                                (default; --work-dir / KL8RESCUE_HOME)
  config.json                        persisted Config
  logs/kl8rescue-YYYYmmdd-HHMMSS.log per-run log (all vlog detail)
  state/
    preflight.txt                    last preflight report
    hwinfo.xml                       GET-HW-INFO from the last probe
    partition_table.xml              READ-PARTITION-TABLE from the last probe
  raw/
    super.raw    + super.raw.json    cached unsparsed images
    tranfs.raw   + tranfs.raw.json
    userdata.raw + userdata.raw.json
  dumps/
    <part>_<off>_<len>.bin           explicit `dump` output
    expdb.bin, expdb.decoded.txt     `dump-expdb` output
    readback_<part>.bin              first 64 MiB of verify readbacks
```

### Sparse cache rules

- `plan_raw_cache_path(raw_dir, entry)` → `<raw_dir>/<partition>.raw`.
- `prepare_sparse_entry(entry, raw_dir)`:
  - detects sparse via magic `0xED26FF3A`;
  - computes `sparse_expanded_size()` from the header/chunks;
  - if `cache_is_valid(cache, src, expanded)` → reuse, only rewrite the
    entry (`file_path`, `fsize`, `expanded_from_sparse=True`);
  - else `unsparse(src, cache)` writes to `cache + ".part"`, verifies
    chunk/block/expanded sizes, then atomically `os.replace`s it and writes
    the `.json` sidecar.
- `cache_is_valid` checks: file exists, size equals expanded size, sidecar
  `src` absolute path matches, `src_size` matches, `src_mtime_ns` matches,
  `raw_size` matches.
- `build_flash_plan(..., prepare=False)` (used by `--dry-run`) skips sparse
  expansion entirely; it still applies the preloader override and static
  entry validation. Dry runs print which sparse images *would* expand.

Preloader override is applied in `build_flash_plan` for both dry and real
runs, and re-validated in `flash_entries` via `precheck_entries`.

---

## 4. Flash pipeline

```
select tokens (presets expanded)
        |
        v
build_flash_plan(cfg, tokens, prepare)
  - parse scatter, filter to storage kind (default ufs)
  - select_entries(): presets / names / @all-downloadable-except=...
    (download_entries() skips NEVER_WRITE_PARTITIONS: efuse, seccfg)
  - apply_preloader_override() for preloader/preloader_backup
  - (prepare only) expand_sparse_entries() -> work/raw/*.raw
  - total_upload = sum(round_up(fsize, 512))
        |
        v
precheck_entries(entries, force_vbmeta)
  - validate_flash_entry(): not efuse/seccfg, is_download, file exists,
    fsize>0, size>0, fsize<=partition size, offset not in
    0xFFFF0000..0xFFFFFFFF
  - preloader name or type SV5_BL_BIN -> check_preloader_wrapped (must pass)
  - vbmeta* -> check_vbmeta; fail unless --force-vbmeta
        |
        v
flash_entries()
  - log plan
  - precheck again (fail closed)
  - READ-PARTITION-TABLE -> non-empty required
  - GET-HW-INFO -> lua0..lua3 sizes (UFS-LUAn bounds for UFS_LU*; skip for
    EMMC regions)
  - for PT regions (UFS-LUA2, EMMC-USER): partition must exist in DA table,
    names match, scatter offset == DA start, fsize <= DA size (scatter size
    > DA size is logged and ignored; DA size is the bound)
  - write_flash_stream(entry): segments of <= 64 MiB, each WRITE-FLASH
    streams 64 KiB chunks with length acks, tail zero-padded to 512
```

Verify: `verify_entries()` reuses the same prepared entries, streams
READ-FLASH slices (`0x10000`) and compares byte-for-byte; first 64 MiB per
partition can be saved as `dumps/readback_<part>.bin`. Resume points are
`PART=OFFSET` and must be `0x1000`-aligned (`parse_verify_resume`).

Dump: `dump_region(da, region_xml, base_offset, length, out_path, slice_len)`
writes atomically (`.part` then replace) and logs SHA-256.

---

## 5. CLI and TUI as front ends

`cli.main()`:

1. `build_parser()` → argparse with global flags before the subcommand
   (`--work-dir`, `--firmware`, `--port`, `--verbose`).
2. `Config.load(resolve_work_dir(args.work_dir))`, apply global overrides,
   `cfg.ensure_dirs()`.
3. Configure logger to `logs/kl8rescue-<timestamp>.log` (console + file).
4. Run `args.func(cfg, args)` inside a top-level exception guard; log the
   exit code and log path in `finally`.
5. Return the command's exit code (0 ok, 1 failure/refusal, 130 Ctrl-C).

Note: `--port` and `--firmware` on subparsers use `argparse.SUPPRESS` so a
global value given before the subcommand is not overwritten by the
subparser default. `cmd_setup`, `cmd_preflight` and `cmd_unlock` read them
with `getattr`.

Command handlers that need the device call `open_session(cfg, args,
require_probe)` which either:
- with `--attach`: `Kl8Session.attach()`;
- otherwise: `Kl8Session.unlock(wait=..., auto_probe=require_probe)`.

`tui.Tui` keeps one `Kl8Session` across actions. TUI actions call the same
`ops.*` functions as the CLI. Write actions print the plan and ask for
confirmation. The TUI uses raw ANSI output plus a small key reader
(`msvcrt.getwch` on Windows, `termios`/`select` on POSIX); it has no
dependency on curses.

---

## 6. Offline verification layers

| Layer | What it proves | How |
|---|---|---|
| `selftest` / `tests/test_offline.py` | Parsers, selection, sparse round-trip, AVB rules, wrapper rules, precheck refusals, config, CLI dry-runs. | Synthetic fixtures; no device. |
| Stock checks (skipped if absent) | Real stock hashes and the known-bad flags=3 vbmeta. | `KL8_TEST_FIRMWARE`, `KL8_TEST_PATCHED_VBMETA`; local assets via `KL8RESCUE_ASSETS_DIR` or `kl8rescue/assets/`. |
| `tests/sim/kl8_da2_exploit_sim.py` | Overflow → free-list write → DPC callback executes the forged chunk. | Unicorn, direct handler call. |
| `tests/sim/kl8_da2_full_sim.py stage` | Full XML frame sequence over the real DA2 main loop installs block A, sets `SLA_OK`, reaches `GET-HW-INFO`. | Unicorn; reference proof for the shipped shellcode. |
| `preflight` | Firmware layout, hashes, scatter counts, sparse sizes, raw cache disk requirement. | Offline against the stock firmware directory. |

---

## 7. Extension points (for another MT6835)

The target-specific surface is intentionally small:

1. `constants.py` — target label, asset hashes, shellcode, USB/SoC IDs,
   BROM/preloader register addresses, DA2 exploit addresses, flash limits,
   scatter filename, preloader candidates, presets.
2. `kl8rescue/assets/` (or `KL8RESCUE_ASSETS_DIR`) — replacement `da1.bin`,
   `da2.bin`, auth blob; update `ASSET_SHA256` and use
   `kl8rescue assets import` / `assets status` to verify.
3. `exploit.py` — only if the wire layout changes (e.g. different handler
   response shape); the generic frame builders usually stay.
4. `checks.py` — if a device's AVB or wrapper format differs (stock UFS
   wrapper and AVB0 are generic).
5. `ports.py` — PID table if the OEM uses a different preloader/BROM PID.
6. `ops.py` — `flash.xml` project prefix check (`FLASH_XML_PROJECT_PREFIX`)
   and scatter filename.
7. `tests/sim/` — re-run the full simulation against the new DA2 to derive
   and prove new offsets.
8. `tests/test_offline.py` — update the pinned stock hashes and synthetic
   fixtures; keep real firmware paths out of source (use env vars).

`docs/PORTING.md` walks through the derivation and checklist.
