# KL8 Near-Brick Recovery Playbook

This is the end-to-end procedure `kl8rescue` automates, written so a device
in the same state can be triaged and recovered step by step. It is derived
from the recovery of one Tecno KL8 (H353HJ, stock
`KL8-H353HJ-U-IN-260701V1726`), where **three independent faults** were
stacked in order:

| # | Fault | Layer | Visible symptom | Fix |
|---|---|---|---|---|
| 1 | `preloader` / `preloader_backup` boot LUNs held the **raw** preloader, not the `UFS_BOOT`-wrapped image | UFS boot LUN format | LED/red-state loop; `0E8D:2000` for ~2.5 s then drops; ~11–12 s cycle; LK never runs | Write `preloader_ufs.img` to both preloader partitions; verify readback |
| 2 | Patched `vbmeta` (`flags=3`) with a stale internal hash | Android AVB (LK stage) | `avb_vbmeta_image.c:207 HASH_MISMATCH`, `avb_ret = 3`, `ASSERT g_boot_info.hdr_loaded`, `HALT reason = 9` → red-state reset loop | Restore stock `vbmeta.img` (`flags=0`, valid self-hash) to `vbmeta_a` |
| 3 | Stale FBE-encrypted `userdata` from a port-era state | Android userspace | Recovery boots, then "Can't boot Android / data may be corrupted" | Factory reset from stock recovery, then reinstall port |

Everything in layers 1–2 requires write access; the tool gets that with
BROM → auth → DA1 → DA2 → SLA bypass (see `docs/PROTOCOL.md`). The recovery
actions themselves are ordinary partition writes.

---

## 0. Guardrails

These hold for every run:

- **Never** write raw `preloader*.bin` to `UFS-LUA0` / `UFS-LUA1`. Only a
  validated `UFS_BOOT` wrapper (`preloader_ufs.img` / `preloader.img` /
  `preloader_emmc.img`) is accepted.
- **Never** write a `vbmeta*` that fails the AVB0 self-hash/flags check
  unless you deliberately pass `--force-vbmeta`. The flags=3 patched blob
  is known to halt this LK.
- **Never** write sparse `super.img` / `tranfs.img` / `userdata.img`
  directly; the stock DA2 space check rejects them. The tool expands them
  to raw first.
- **Never** write `efuse` or `seccfg`, and never run OTP/auth tampering.
  The tool enforces this: both names are in `NEVER_WRITE_PARTITIONS`,
  dropped from `all`/`full` expansion, and refused if requested explicitly.
- **Never** send `CMD:CAN-HIGHER-USB-SPEED` (it destabilises the CDC port
  on this device) and never call `CM_Request_Device_Eject`. Ports are
  closed with `cancel_read` / `cancel_write` / `close`.
- **One process per COM port.** Close SP Flash Tool, mtkclient and any
  serial terminal first.
- **Do not poke `0E8D:0003` while DA2 is live** — BROM and DA2-over-USB
  share that PID. If a probe writes BROM bytes into a live DA2 session the
  port can wedge until the phone is power-cycled back into BROM.
- After the final write, hand off with a **cold boot** (power off, power
  on), not only DA's reset command.
- Run only on hardware you own or are authorized to service.

---

## 1. Triage: which layer is it?

Work top-down; a higher layer masks every layer below it.

| Observation | Likely layer | First check |
|---|---|---|
| `0E8D:2000` appears briefly then vanishes, repeating every ~11–12 s; no LK | Preloader wrapper (layer 1) | `preflight` shows whether a wrapped preloader exists; `preloader-check` on the file that was last written |
| BROM `0E8D:0003` is reachable, DA loads, but writes fail or handlers are refused | SLA / block A not installed | `probe --attach`; `DA.SLA` must read `ENABLED` |
| Device reaches LK, then halts/resets; `expdb` contains `HASH_MISMATCH` / `avb_ret = 3` | vbmeta / AVB (layer 2) | `expdb-decode` output; `vbmeta-check` on the image that was written to `vbmeta_a` |
| Recovery UI says "Can't boot Android / data may be corrupted"; adb/fastboot not exposed there | Data/FBE (layer 3) | Boot into stock recovery; factory reset |
| Phone boots to setup, but account/cloud/carrier gate blocks use | Not a boot-chain fault | Out of scope for this tool; a factory reset does not clear cloud locks |
| No USB endpoint at all, no LED, no charge response | Hardware / battery / PMIC | Not addressable by software; inspect hardware first |

Port check before anything else:

```
python -m kl8rescue ports
```

On a looping preloader you may catch `0E8D:2000`; on a healthy booted device
`0E8D:2001` appears only while a DA is running (normally nothing is
attached).

---

## 2. Layer 1 — get into BROM and install block A

1. Power the device off completely (hold Power 10–15 s if it loops), unplug
   USB.
2. Confirm the firmware directory is ready:

   ```
   python -m kl8rescue preflight
   ```

   This is offline. Do not skip it if the folder or files changed. It
   verifies the local vendor assets, the stock scatter, the wrapped preloader,
   all stock `vbmeta*` images, image bounds, and sparse expansion sizes.

3. Start the unlock and connect USB when prompted:

   ```
   python -m kl8rescue unlock --wait 600
   ```

   What happens (visible in the log):

   - waits for `0E8D:2000` or `0E8D:0003`;
   - on preloader: handshake, wait for USBDL register `0x1001A080` to settle
     to `0x444CFFFC`, set `0x444CFFFD`, program watchdog registers, software
     reset → BROM enumerates;
   - BROM handshake, `HW_CODE = 12 09 00 00` (MT6835), target config;
   - `SEND_AUTH` with local `v5_auth` → ACCEPTED;
   - `SEND_DA` `da1.bin` at `0x02000000` → JUMP_DA;
   - DA1 init, `BOOT-TO` DA2 at `0x40000000` (signature trailer stripped,
     `0x400`-byte chunks);
   - `SECURITY-SET-FLASH-POLICY` overflow → block A installed;
   - probe: `GET-HW-INFO`, `READ-PARTITION-TABLE`, `GET-SYS-PROPERTY DA.SLA`.

   Success ends with `unlock: DA2 is up with SLA enabled` and the probe
   line showing `sla_enabled=True` and the partition count (154 on stock).

4. If the unlock fails part-way, do **not** hammer it. Power-cycle the
   phone, close other tools, and retry. The failure line in the log tells
   whether it was endpoint wait, auth, DA1 init, DA2 boot, exploit, or
   probe.

The probe also writes `work/state/hwinfo.xml` and
`work/state/partition_table.xml`, which later steps and `partitions
--cached` reuse.

---

## 3. Layer 2 — preloader wrapper fault

### 3.1 Confirm

- The scatter lists `preloader_kl8_h353.bin` (raw, `MMM\x01...`) for both
  `preloader` (`UFS-LU0`) and `preloader_backup` (`UFS-LU1`).
- `preflight` shows a valid wrapped preloader in the firmware folder:
  `preloader_ufs.img`, 401,332 bytes, payload at `0x1000`, payload size
  `0x60fb4` equal to the raw preloader hash.
- If a raw preloader was written to the boot LUNs, BROM cannot launch it:
  the `0E8D:2000` window appears and drops in a loop and LK never starts.

### 3.2 Fix

```
# show the substitution without touching the device
python -m kl8rescue flash preloader --dry-run

# unlock + write both boot LUNs + read back + reset DA
python -m kl8rescue flash preloader --verify --reboot
```

The planner lists `preloader` and `preloader_backup` pointing at
`preloader_ufs.img` (not the scatter's raw file). `flash_entries` checks the
wrapper again before writing, validates the LU bounds (`lua0_size`,
`lua1_size`), and writes at offset 0 of `UFS-LUA0` and `UFS-LUA1`. The
verify pass reads both partitions back and compares against the wrapped
file.

Pass condition for this layer:

- readback SHA-256 equals `529d1cfb2d481a0524f4515dd0c444bd6c911a8f5c255c95f0b2df040e0bb4db`
  (stock `preloader_ufs.img`);
- first 16 bytes read `55 46 53 5f 42 4f 4f 54 01 00 00 00 00 10 00 00`
  (`UFS_BOOT`, 0, 1, 0x1000);
- `preloader_ufs.img` has raw preloader at `0x1000`.

After a cold boot the preloader and LK run again. If the screen still
loops, the fault is now in the next layer — dump and decode `expdb` before
writing anything else.

### 3.3 Note on why the manual write failed

The scatter intentionally points at the raw payload; the vendor flash tool
wraps it when the target region is a UFS boot LUN. A manual DA
`WRITE-FLASH` of the raw file writes bytes 0..`0x60fb3` directly to the boot
LUN, so BROM sees `MMM\x01` where it expects `UFS_BOOT`. The tool never
plans that: the override is unconditional and the precheck refuses raw
images by name or type.

---

## 4. Layer 3 — vbmeta / AVB red-state loop

### 4.1 Confirm from expdb

Dump and decode the 128 MiB `expdb` ring:

```
python -m kl8rescue dump-expdb
```

or, if you already have a dump:

```
python -m kl8rescue expdb-decode kl8_dump_expdb4.bin
```

Look for the AVB block repeated across boots:

```
avb_vbmeta_image.c:207: ERROR: Hash does not match!
avb_slot_verify.c:754: ERROR: vbmeta_a: Error verifying vbmeta image: HASH_MISMATCH
[AVB] avb_ret = 3
ASSERT FAILED at (app/mt_boot/boot_info.c:181): g_boot_info.hdr_loaded
HALT: action = 0, reason = 9
```

On the reference 128 MiB dump the decode reports 71,820 runs in 218
clusters, 5,261,082 printable bytes, and markers `avb=309`, `vbmeta=96`,
`verity=87`, `lk=6981`, `panic=2128`, `wdt=1211`, `sla=389`. Marker counts
include stale regions of the ring; trust the repeated cluster near the tail
(or the highest offsets), not one-off old strings such as `Failed to wipe
userdata` or bootloader string tables.

Check the candidate images offline:

```
python -m kl8rescue vbmeta-check "E:\...\stock\vbmeta.img"        # PASS, flags 0
python -m kl8rescue vbmeta-check "<path-to-patched>\vbmeta.img"    # FAIL, flags 3
```

For the known-bad port file the tool prints `flags: 0x3
HASHTREE_DISABLED|VERIFICATION_DISABLED`, `hash ok: False`, stored
`6f04223f...` vs computed `e0cb2b8d...`.

### 4.2 Why it fails

Both candidate port vbmeta files (the first patched copy, its `next` copy,
and the alternate build copy) are byte-identical to stock except byte `0x7B`:
`0x00 → 0x03`. The AVB auth block stores `SHA-256(header || aux)`; the
header includes the flags word, so changing the flags without re-signing
invalidates the self-hash first. Stock LK checks that before reading any
descriptors, so it asserts, halts and resets. Flashing through fastboot with
`--disable-verity --disable-verification` worked because fastboot rewrites
the vbmeta buffer during upload; a raw `WRITE-FLASH` of the same blob does
not.

### 4.3 Fix

Only write the stock signed `vbmeta.img` (or a properly re-signed image
whose signature verifies against the device key — not covered here):

```
python -m kl8rescue flash vbmeta --dry-run     # shows 3 entries, precheck PASS
python -m kl8rescue flash vbmeta --verify --reboot
```

`flash vbmeta` expands to `vbmeta_a`, `vbmeta_system_a`, `vbmeta_vendor_a`,
all stock, all `flags=0` with valid self-hash. The AVB check runs in the
planning precheck and again in `flash_entries` before any write. With
`--verify`, the tool reads each partition back and compares bytes; the
stock readback SHA-256 is `bb0a8b6d6299c94a11c5eb248a040cc2bb775fde88053ffee4b14fee1ca48b3c`.

To write a candidate image directly:

```
python -m kl8rescue flash-file vbmeta_a "E:\...\stock\vbmeta.img" --verify --reboot
```

A flags=3 image is refused at precheck. Passing `--force-vbmeta` overrides
that gate; the boot loop will come back unless the image is actually valid.
`flash-file` also refuses to write a raw preloader regardless of that flag.

Cold boot after the vbmeta fix. If the phone reaches recovery instead of
Android, move to the data layer.

---

## 5. Layer 4 — stale userdata / FBE

Symptom: LK passes, recovery starts, but shows "Can't boot Android / data
may be corrupted" with "Try again" and "Factory reset" (no adb/fastboot in
that UI). Cause: the old port-era encrypted `userdata` does not match the
stock FBE/keystore state.

Fix: choose **Factory reset** in recovery. Stock Android boots through
setup. Then reinstall the custom recovery/kernel/port through the documented
fastboot/recovery route. Do not try to fix this layer by writing vbmeta or
boot from DA; those pass.

This layer wipes user data. Back up anything you still need through
whichever interface remains available before resetting.

---

## 6. End-to-end sequence (post-process summary)

For a device in the full stacked-fault state:

1. Power off 10–15 s, unplug.
2. `python -m kl8rescue assets status` and `python -m kl8rescue preflight`
   — confirm local vendor assets, firmware layout, wrapped preloader and
   stock vbmeta set.
3. `python -m kl8rescue unlock --wait 600` — end state: DA2 up, SLA enabled,
   partition table cached.
4. `python -m kl8rescue flash preloader --verify --reboot` — fix layer 1
   (wrapped preloader to `UFS-LUA0` and `UFS-LUA1`).
5. `python -m kl8rescue flash vbmeta --verify --reboot` — fix layer 2
   (stock `vbmeta*` set; this also re-unlocks automatically).
6. Cold boot; if recovery reports data corruption, factory reset — fix
   layer 3.
7. Optional: `python -m kl8rescue verify bootchain` if boot/recovery images
   are in doubt; `flash bootchain --verify` restores them.
8. Re-apply the port/kernel/recovery via the fastboot/recovery route; keep
   the stock signed `vbmeta.img` unless you have a properly signed
   replacement.
9. If a fault recurs, `dump-expdb` and read the last cluster's markers
   before touching anything else.

For the stock restore path when the device is already unlocked and the
partition layout matches: `flash full --verify --reboot` (all downloadable
UFS partitions except `userdata`), or `flash all` to include `userdata`.
Both need the ~13.2 GiB raw cache in `work/raw` for `super`, `tranfs` and
`userdata`. Run `flash full --dry-run` first and read the plan.

---

## 7. Reading expdb decode output

`decode_expdb()` output has two parts:

1. **Cluster dump** — printable runs joined per cluster, with file offsets
   in `[0x...]` style context. Boot logs repeat: the AVB failure block
   appears once per cold boot, and each occurrence ends at `HALT`/reset.
2. **Summary** — `runs=`, `clusters=`, `text=`, and `markers:` counts.

Marker keys and what they hint at:

| Marker | Points to |
|---|---|
| `avb`, `vbmeta`, `verity` | AVB verification failures, hash mismatch, flags issues |
| `panic`, `wdt` | Kernel panic / watchdog reset, often after an LK halt |
| `lk`, `boot`, `dram`, `ufs` | Boot stage context and storage init |
| `sla`, `drm`, `kedump` | DA/security and kernel dump context |

Treat the decode as evidence, not proof by count: ring buffers keep old
entries. Match the newest block (near the end of the dump or the repeated
pattern from the last several boots) and read its exact assertion line
before writing anything.

---

## 8. When not to use this tool

- **No USB endpoint and no LED**: hardware first.
- **Cloud/account/carrier locks**: separate from the boot chain; a reset or
  DA flash does not clear them. This tool covers recovery of the boot chain
  and firmware only.
- **Another MT6835 model**: do not run the KL8 DA2 exploit against a
  different DA2 build. The offsets are pinned to the KL8 stock `da2.bin`.
  Use `docs/PORTING.md` to derive the new build's values safely and verify
  with the Unicorn harness first.
- **A device you do not own or are not authorized to service**.

---

## 9. Post-recovery checklist

- [ ] Cold boot reaches Android setup / launcher.
- [ ] `preloader` and `preloader_backup` readback hash matches stock
      wrapped image.
- [ ] All three `vbmeta_*` pass `vbmeta-check` and `verify vbmeta`.
- [ ] `work/state/partition_table.xml` is the expected 154-entry table.
- [ ] Run log of the last flash shows `static precheck PASS`, `PT ok` lines,
      and `flash: all selected partitions written OK`.
- [ ] If port/kernel/recovery was reinstalled, it boots and recovery works.
