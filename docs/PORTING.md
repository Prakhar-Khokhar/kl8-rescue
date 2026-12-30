# Porting KL8 Rescue to Another MT6835 Device

`kl8rescue` is split so the protocol, flashing engine and CLI/TUI stay put
while the device-specific surface is replaced. This guide lists that
surface, the derivation workflow for the DA2 bypass, and what does **not**
transfer. It is written for a same-family MT6835 / Dimensity 6300 target
first, then notes what changes on other MTK builds.

The single most important rule: **the stock DA2 exploit is binary-specific.**
Any address or shellcode byte from the KL8 build is invalid on another
DA2 until re-derived and proven in the offline Unicorn harness.

---

## 1. What carries, what does not

| Layer | Carries? | What to do on the new device |
|---|---|---|
| Serial handshake `A0 0A 50 05`, BROM command set (`FD/D8/D1/D4/E2/D7/D5`), `0x100` siglen, XOR16 | Yes (generic MTK BROM) | Update `HW_CODE_FULL` after reading `GET_HW_CODE`. |
| Preloader USBDL + WDT reset trick | Pattern carries; addresses/values may not | Re-derive `USBDL_ADDR`, `USBDL_DISABLED/ENABLE`, WDT base/values from the device's preloader dump, or use BROM directly (`--no-recover`). |
| `v5_auth` | No (SoC/SLA policy-specific) | Find a working auth blob for that build; store in assets or use `--auth-file`. |
| `da1.bin`, `da2.bin` | No (project/SoC build-specific) | Extract from the device's own firmware package; update `ASSET_SHA256`. |
| DA1 XML init + `BOOT-TO` | Yes (generic XML protocol) | Check load address (`DA2_ADDR`) and `DA2_SIGLEN`; chunks default `0x400`. |
| DA2 SLA bypass | No | Re-derive addresses, register state, chunk words, shellcode and block-A installer for the new `da2.bin`. |
| Flash primitives (`WRITE-FLASH`, `READ-FLASH`, `GET-HW-INFO`, `READ-PARTITION-TABLE`) | Yes (block-A API) | Check DA space limits, sparse behaviour, partition naming and LU sizes. |
| `UFS_BOOT` wrapper and AVB0 checks | Yes (generic formats) | Update candidate file names and known-good/bad hashes. |
| Scatter offsets/sizes, partitions, presets | No (per firmware) | Parse the new scatter; adjust `SCATTER_FILENAME`, `PRESETS`, region map if needed. |
| Recovery procedure for preloader / vbmeta / userdata faults | Yes (same failure modes on locked MTK UFS phones) | Use the device's own stock wrapped preloader and stock `vbmeta` set. |
| Vendor unlock policy | No | DA write access is not bootloader unlock; see §6. |

---

## 2. Files to touch

| Item | Where | Notes |
|---|---|---|
| Target label, app name/version | `kl8rescue/constants.py` (`TARGET_LABEL`) | Cosmetic. |
| Asset paths + `ASSET_SHA256` | `constants.py` | `da1.bin`, `da2.bin`, auth blob hashes. |
| `STAGE1`, `STAGE2`, their SHA-256 | `constants.py` | Replace with newly assembled shellcode. |
| USB / BROM IDs (`HW_CODE_FULL`) | `constants.py` | Read via `0xFD`; e.g. MT6835 is `12 09 00 00`. |
| Preloader registers (`USBDL_*`, `WDT_*`) | `constants.py` | Re-derive from preloader disassembly or use `--no-recover`. |
| DA2 exploit constants | `constants.py`, comments in `exploit.py` | `DPC_CB_M4`, `SENTINEL`, `SLA_OK_ADDR`, `SLA_R6`, `BLOCK_A_INSTALLER`, `FAKE_MERGED_LEN_WORD`, `BRANCH_WORD`, `XML_PAD_LEN`, `FRAME_LEN`, `CHUNK_LEN`, `STAGE2_OFF`. |
| DA2 address / siglen | `constants.py` (`DA1_ADDR`, `DA2_ADDR`, `DA2_SIGLEN`) | From the new firmware download flow. |
| Flash limits | `constants.py` (`FLASH_SEG_MAX`, `FLASH_CHUNK_DEFAULT`, `FLASH_MEM_TAG`) | Re-check per DA build. |
| Scatter + flash.xml names | `constants.py` (`SCATTER_FILENAME`, `FLASH_XML_RELPATH`, `FLASH_XML_PROJECT_PREFIX`) | If the package layout differs. |
| Preloader candidates | `constants.py` (`PRELOADER_WRAP_CANDIDATES`, `PRELOADER_RAW_CANDIDATES`) | Names in the new package. |
| Presets and known hashes | `constants.py` (`PRESETS`, `KNOWN_*`) | Scatter partition names, stock reference hashes. |
| Never-write partitions | `constants.py` (`NEVER_WRITE_PARTITIONS`) | Defaults to `efuse`, `seccfg`; review against the new scatter (some vendors add OTP/security partitions). |
| Region map / PT regions | `constants.py` (`REGION_XML`, `PT_REGIONS`, `USER_REGION_BY_STORAGE`) | Adjust if the new scatter uses different region spellings or a different user LU. |
| Local vendor assets | `kl8rescue/assets/` or `KL8RESCUE_ASSETS_DIR` | Replace files, update `ASSET_SHA256`, verify with `assets status`; never commit binaries. |
| Port classification | `ports.py` (`classify`) | If PIDs differ. |
| Tests | `tests/test_offline.py`, `tests/sim/` | Update pinned hashes, path defaults, expected counts. |

`ops.py` contains a `flash.xml` project-prefix check (`FLASH_XML_PROJECT_PREFIX`);
change it to the new package's `<project>` prefix (or relax it if the new
vendor does not ship `download_agent/flash.xml`).

---

## 3. Step-by-step port

### Step 1 — Collect the target's own binaries

From the new device's stock firmware package collect:

- scatter (`*_Android_scatter.txt` or equivalent)
- `da1.bin`, `da2.bin` (or the files `download_agent/flash.xml` names as
  `dagent`)
- wrapped preloader image(s) and the raw preloader
- stock `vbmeta*.img`
- an auth candidate that works for that SoC/SLA class (catalog or test).

Verify each with the offline tools first:

```
python -m kl8rescue preloader-check preloader_<...>.img
python -m kl8rescue vbmeta-check vbmeta.img
```

### Step 2 — Replace assets, update `constants.py`

Copy the new files into `kl8rescue/assets/` (or point
`KL8RESCUE_ASSETS_DIR` at a local directory), update `ASSET_SHA256` for the
new target, then verify with `python -m kl8rescue assets status`. Update every
value in the table above that the new package changes. Keep the *protocol*
constants (frame magic, BROM cmds) unchanged unless you have evidence the new
BROM differs. Never commit the replacement binaries; `.gitignore` keeps them
local.

### Step 3 — BROM entry and auth

- If the device can enter BROM directly (`0E8D:0003`), you can skip the
  preloader watchdog trick: `unlock --no-recover` opens BROM immediately.
- If it loops preloader, derive the preloader itself: after handshake, the
  tool polls `USBDL_ADDR`; check the new preloader's `0xFD/D1/D4` command
  interface exists on the same preloader protocol, and find the USBDL flag
  variable plus the watchdog registers by disassembly. Update constants or
  keep `--no-recover` and enter BROM manually.
- Test auth in isolation: `unlock` logs `SEND_AUTH result: ACCEPTED` only
  when the blob is accepted. Wrong auth is usually rejected or ignored.
  `--auth-file` on `setup` swaps the blob without editing assets.

### Step 4 — Boot DA1 and DA2

`unlock` logs each milestone. If DA1 init fails, check `DA1_ADDR` and
whether the XML command names differ. If `BOOT-TO` fails, check
`DA2_ADDR`, the `0x100` signature trailer assumption, and the upload chunk
(usually `0x400`).

Do not send the exploit until the KL8 exploit has been **completely**
re-derived for the new DA2 (next step).

### Step 5 — Re-derive the DA2 SLA bypass

All work is offline against the new `da2.bin`:

1. **Load and locate**
   - Disassemble the new DA2 at its load base (`0x40000000` on KL8; check
     the new base).
   - Find the `CMD:SECURITY-SET-FLASH-POLICY` handler: string reference to
     that command name, then the handler function. On KL8 it is
     `0x4000868c`.
   - Find the download helper it calls (`fp_read_host_file` analogue) and
     confirm the packet-length bug still exists: a host size ack of
     `OK@0xffffffff` wraps remaining-length bookkeeping and a following
     chunk overruns the heap block. Newer DA2 builds may fix this; if the
     length is clamped, this exploit does not apply and you need a new bug.
2. **Trace the error path**
   - On abort (`NO`), the handler deletes the parsed XML and frees the
     corrupted chunk.
   - In the free-list unlink/merge, identify:
     - the DPC callback slot address − 4 (KL8: `DPC_CB_M4 = 0x400650E8`;
       the callback itself is at `+4`);
     - the heap list sentinel (`SENTINEL`, KL8 `0x400651C8`);
     - the forged merged-length word so the size field decodes as a NOP
       (`0xE19FFFF0` on KL8);
     - the branch word that skips the two header words (`0xEA000002` =
       `b +0x10`).
3. **Find the SLA flag and block-A installer**
   - Which security flag does the main loop / SLA check read before
     treating SLA as satisfied? (KL8: `0x400651b0`, written via `r6-0xc`
     where `r6 = 0x400651bc` at stage-1 entry.)
   - Which function installs the full-permission handler table (block A)?
     On KL8 the handler calls it via `bl` at `0x4000873c`, target
     `0x40002420`. Trace what that function registers.
   - Confirm what register holds the command buffer (`sl`/`r10` on KL8) so
     stage 2 can be placed in it at a known offset.
4. **Rebuild shellcode**
   - Stage 1 must: repair whatever registers the header decode path
     clobbers (`r5`), set the SLA flag, build a clean fake free chunk at a
     safe heap offset (KL8: `cmdbuf + 0x1000000`, length `0x10000000`; keep
     within mapped RAM), link it into the sentinel, and branch to stage 2.
   - Stage 2 must preserve registers, call the block-A installer, clear the
     handler status register (KL8 `r9/sb = 0`), and return.
   - The KL8 assembly source of truth is `tests/sim/` and the comments in
     `exploit.py`; assemble with Keystone, disassemble-check with Capstone,
     embed the bytes in `constants.py`, update `STAGE1_SHA256` /
     `STAGE2_SHA256`.
   - Check the XML frame length and layout: the policy XML must fit before
     `XML_PAD_LEN` (trailing spaces), NUL terminates the XML string
     (`XML_PAD_LEN`), stage 2 sits at `STAGE2_OFF` inside the buffer, and
     `FRAME_LEN = STAGE2_OFF + len(stage2)`. Update those constants and
     `build_policy_xml()` if the command arg names differ.
   - The overflow chunk size (`CHUNK_LEN`) is `0x10 + len(stage1)`; update
     `STAGE1_LEN`, `STAGE2_LEN` and the builders in `exploit.py` if the
     chunk or handler response shape changes.
5. **Prove it offline with Unicorn**
   - `tests/sim/kl8_da2_exploit_sim.py` calls the handler directly with a
     scripted channel. Point `KL8_DA2=<new da2.bin>`; update the mapped
     heap base/size, stack, handler address, and expected `DPC cb` inside
     the sim for the new build.
   - `tests/sim/kl8_da2_full_sim.py stage` boots the DA2, runs the real
     XML main loop and the `stage1`/`stage2` flow. Update its addresses
     (`INSTALL_A`, `GET_HW_INFO`, stub pages, `STOP` addresses) and its
     expected markers.
   - Pass condition: `HIT install_blockA`, `SLA_OK=00000001`, handler table
     populated (including `CMD:WRITE-FLASH`, `CMD:READ-FLASH`,
     `CMD:GET-HW-INFO`), and the harness reaches the first block-A handler.
6. **On-device bring-up order**
   - First run `unlock --no-probe` (exploit + no probe). Then, on the live
     DA2, run `probe --attach` and confirm:
     - `GET-HW-INFO` returns storage type and `lua*_size` fields;
     - `READ-PARTITION-TABLE` returns a non-empty table;
     - `GET-SYS-PROPERTY DA.SLA` contains
       `<item key="DA.SLA">ENABLED</item>`.
   - Do read-only checks (`GET-SYS-PROPERTY`, `GET-HW-INFO`,
     `READ-PARTITION-TABLE`) first. Then read back a small partition
     (`dump vbmeta_a --length 0x1000`) and compare with the stock file
     before attempting any write.
   - Keep a power-cycle plan: a failed exploit leaves the device in an
     unknown state; power off before retrying.

### Step 6 — Adapt flash and probe checks

- `flash_entries` requires the DA partition table and checks `UFS-LUA2`
  (or `PT_REGIONS`) names and starts against the scatter, plus `lua0..3`
  bounds from `GET-HW-INFO`. If the new DA reports different tag names for
  LU sizes or a different user region, adjust `hw_lu_sizes()`,
  `REGION_XML`, `PT_REGIONS`, `USER_REGION_BY_STORAGE`.
- Test the DA's maximum `WRITE-FLASH` size before trusting `FLASH_SEG_MAX`
  (KL8 showed failure around a 128 MiB command; 64 MiB segments are safe).
- Check sparse behaviour: if the new DA accepts sparse images, the
  expansion step can be skipped by pre-setting `expanded_from_sparse`/using
  raw entries; if it rejects them like KL8, keep the cache path.
- Probe field names: `probe_block_a()` looks for `<item key="DA.SLA">` and
  parses HW-INFO/partition table. Update the expected string if the new DA
  labels it differently.
- The `flash.xml` check in `preflight` expects tags `<project>`,
  `<security_version>`, `<key_version>`, `<tran_auth_version>`,
  `<dagent>`. If the new package omits or renames them, relax the preflight
  check rather than faking the file.

### Step 7 — Update checks and tests

- Preloader: stock UFS wrapper format is generic. Add the new package's
  wrapped file name to `PRELOADER_WRAP_CANDIDATES` and update
  `KNOWN_STOCK_PRELOADER_UFS_SHA256`.
- vbmeta: generic AVB0. Update `KNOWN_STOCK_VBMETA_SHA256`; add any known
  bad patched hashes to `KNOWN_BAD_PORT_VBMETA_SHA256` (currently a single
  value used in tests).
- Tests: update the default firmware path in `tests/test_offline.py`
  (`FW_DEFAULT` / `KL8_TEST_FIRMWARE`), path to the known-bad vbmeta, pinned
  hashes and expected counts (`preflight`). Add synthetic fixtures for any
  new partition names used in presets.
- Run:

  ```
  python -m unittest discover -s tests -v
  python -m kl8rescue selftest
  python -m kl8rescue preflight
  python -m kl8rescue flash <preset> --dry-run
  cd tests\sim
  python kl8_da2_exploit_sim.py stub
  python kl8_da2_full_sim.py stage
  ```

---

## 4. Porting checklist

- [ ] New `da1.bin`, `da2.bin`, auth blob available locally via
      `kl8rescue/assets/` or `KL8RESCUE_ASSETS_DIR`; `ASSET_SHA256` updated;
      `assets status` passes (files remain untracked in git).
- [ ] `TARGET_LABEL`, `HW_CODE_FULL`, USB PIDs (if changed) updated.
- [ ] Preloader USBDL/WDT addresses verified or `--no-recover` workflow
      confirmed.
- [ ] `DA1_ADDR`, `DA2_ADDR`, `DA2_SIGLEN` confirmed.
- [ ] DA2 handler located; `fp_read_host_file` bug confirmed present.
- [ ] `DPC_CB_M4`, `SENTINEL`, `SLA_OK_ADDR`, `SLA_R6`,
      `BLOCK_A_INSTALLER`, `FAKE_MERGED_LEN_WORD`, `BRANCH_WORD` re-derived.
- [ ] New stage 1/stage 2 assembled, embedded, hashes updated; frame
      constants (`XML_PAD_LEN`, `FRAME_LEN`, `CHUNK_LEN`, `STAGE2_OFF`)
      re-checked.
- [ ] Both Unicorn harnesses pass against the new `da2.bin`
      (`HIT install_blockA`, `SLA_OK=1`, block-A table populated).
- [ ] On-device: `unlock --no-probe`, then `probe --attach` shows
      `DA.SLA: ENABLED`; read-only dump works.
- [ ] Scatter filename, presets, region names, flash.xml project prefix,
      preloader candidate names updated.
- [ ] `FLASH_SEG_MAX`, chunk size, sparse behaviour re-tested.
- [ ] Stock hashes updated; offline tests, `selftest`, `preflight`, all
      dry-runs pass.
- [ ] Recovery playbook reviewed for the new package's wrapped preloader,
      stock vbmeta hashes and partition names.

---

## 5. What explicitly does not carry

- KL8 exploit addresses do not survive a new `da2.bin` — not even a minor
  firmware revision. Re-verify.
- KL8 stage 1 assumes the command buffer register (`sl`), the heap fault
  layout (`cmdbuf + 16 MiB` inside mapped heap), and `r5` clobber repair.
  Any of those can differ.
- The `v5_auth` blob is not a universal key.
- `PRELOADER_WRAP_CANDIDATES` file names, scatter partition names and
  offsets, and preset lists are from the KL8 package.
- Known hashes in `constants.py` and tests are KL8 stock reference values.

---

## 6. Same-SoC vendor caveats (Oppo / Vivo / Realme / etc.)

Same Dimensity 6300 does not mean the same unlock path:

1. **De-brick and stock flashing** via BROM + DA are plausible if you can
   enter BROM (watchdog trick or hardware key combo/test point), have an
   accepted auth candidate, and the vendor DA2 has a workable bug or a
   proper signed DA/flow. The `UFS_BOOT` wrapper, AVB rules and scatter
   parsing are the same.
2. **Bootloader unlock is not provided by DA write access.** Even with
   block-A handlers, LK/AVB still verifies boot/vbmeta against the device's
   embedded key. You can restore signed stock images; you cannot boot a
   modified kernel or vbmeta unless the lock state is changed through LK/TEE
   by a device-specific exploit.
3. `seccfg` / unlock state / TEE-backed rollback and attestation are not
   changed by the transient DA2 memory patch. Do not write `seccfg` blindly.
4. Vendor DA2 builds differ even on the same SoC. Run the derivation in
   step 5 for each build. Newer MediaTek builds increasingly patch BROM
   USBDL, enforce preloader signatures, or fix the download-length bug; a
   port is only viable if the specific bug is still present.
5. Non-MediaTek devices (Qualcomm, Unisoc, Exynos) do not share this BROM
   flow at all.
