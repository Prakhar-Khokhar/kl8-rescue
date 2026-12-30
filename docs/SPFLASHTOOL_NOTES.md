# SP Flash Tool Package Notes (Stock KL8 Firmware)

What was observed inside the stock Tecno KL8 package and how it relates to
`kl8rescue`. This is reference material for porting and for understanding
why the tool refuses certain files that the stock package contains.

Package: `KL8-H353HJ-U-IN-260701V1726`

---

## 1. Package layout

| Path | Size | Notes |
|---|---|---|
| `MT6835_Android_scatter.txt` | 70,556 | Scatter used by `kl8rescue` (`SCATTER_FILENAME`). |
| `MT6835_Android_scatter.xml` | 117,364 | XML form referenced by `download_agent\flash.xml`. |
| `download_agent\flash.xml` | 550 | Project metadata for SP Flash Tool. |
| `download_agent\flash.xsd` | 889 | Schema for `flash.xml`. |
| `download_agent\DA_BR.bin` | 879,944 | DA bundle used by SP Flash Tool (sha256 `f7c937f566669fca...`). Not extracted or used by `kl8rescue`. |
| `preloader_kl8_h353.bin` | 397,236 | Raw preloader payload (sha256 `7f22af4b6ef955dd...`). **Listed in the scatter.** |
| `preloader_raw.img` | 397,236 | Same raw payload under another name. |
| `preloader_ufs.img` | 401,332 | `UFS_BOOT` wrapped image (sha256 `529d1cfb2d481a05...`). |
| `preloader.img`, `preloader_emmc.img` | 401,332 | Byte-identical to `preloader_ufs.img`. |
| `vbmeta.img` | 12,288 | Stock AVB, sha256 `bb0a8b6d6299c94a...`, flags 0. |
| `vbmeta_system.img` | 4,096 | sha256 `bcf4457a6b514a86...`. |
| `vbmeta_vendor.img` | 4,096 | sha256 `9c65d9f68598e41d...`. |
| `super.img` | 6,409,013,128 | Android sparse; expands to `0x277b9a000` (9.87 GiB). |
| `tranfs.img` | 1,573,012 | Android sparse; expands to `0x13266000` (306 MiB). |
| `userdata.img` | 9,687,388 | Android sparse; expands to `0xc0000000` (3 GiB). |
| `scatter_checksum.xml` | 2,060 | 29 ADD checksums for scatter images. |
| `tool_custom.ini` | 71 | After-sales build prefix (`TECNO/KL8-IN/TECNO-KL8:14`). |
| `version.csv` | 362 | Base vs India variant table. |
| `India\` | — | Alternate variant: `India_scatter.xml`, `scatter_checksum.xml`, `super.img`, `vbmeta.img`, `logo.img`, `md1img.img`, `tkv.img`, `tool_custom.ini`. |
| `APDB_MT6835___W2426`, `*_ENUM` | — | Platform database files, not used by the tool. |
| `efuse.img` | 512 | Present in the scatter as a downloadable `UFS_LU2` entry (and as `EMMC_USER`); excluded from every `kl8rescue` write path by `NEVER_WRITE_PARTITIONS` (`efuse`, `seccfg`). |

---

## 2. `download_agent\flash.xml`

```xml
<flash-mode>
    <project>kl8_h353</project>
    <dagent>DA_BR.bin</dagent>
    <scatter>../MT6835_Android_scatter.xml</scatter>
    <build_version>alps-mp-t0.mp1.rc-V11.316_reallytek.t0mp1rc.k6985v1.64_P36</build_version>
    <build_time>2026-06-30 23:57:21</build_time>
    <version>1.0</version>
    <contact>Fengping.Yu</contact>
    <security_version>3.0</security_version>
    <key_version>V5</key_version>
    <efuse_enable>yes</efuse_enable>
    <tran_auth_version>V1</tran_auth_version>
</flash-mode>
```

`kl8rescue preflight` checks:

- `download_agent\flash.xml` exists;
- `<project>` starts with `kl8` (constant `FLASH_XML_PROJECT_PREFIX`);
- logs `security_version`, `key_version`, `tran_auth_version` and `dagent`.

It does **not** use `DA_BR.bin` or the SP Flash Tool auth flow. The
`<efuse_enable>yes</efuse_enable>` tag is SP Flash Tool metadata; `kl8rescue`
never selects `efuse` and never writes to it.

---

## 3. Scatter structure

`MT6835_Android_scatter.txt` is the classic MTK YAML-like format with
`config_version: V2.2.0`, `platform: MT6835`, `project: kl8_h353`, and two
storage blocks:

- `storage_type: EMMC` (contains `preloader`, `vbmeta_a`, `vbmeta_system_a`,
  `vbmeta_vendor_a`, `te`, `gz`, `boot_a`, ... plus many in `EMMC_USER`);
- `storage_type: UFS` with `UFS_LU0` (`preloader`), `UFS_LU1`
  (`preloader_backup`), and `UFS_LU2`/`UFS_LU3` partitions at addresses that
  are offsets inside the LU.

The device is UFS. `kl8rescue` filters to `ufs` by default
(`filter_storage(entries, "ufs")`): 77 UFS entries, 29 downloadable UFS
entries, 154 entries total in the raw parse. The DA driver maps
`UFS_LU0..3` to `UFS-LUA0..3` via `REGION_XML`; `WRITE-FLASH` uses the
region name and the partition offset (`linear_start_addr`).

Key UFS layout facts:

| Partition | Region | Start | Size | Scatter file |
|---|---|---|---|---|
| `preloader` | `UFS_LU0` | `0x0` | `0x100000` | `preloader_kl8_h353.bin` (raw in scatter) |
| `preloader_backup` | `UFS_LU1` | `0x0` | `0x100000` | `preloader_kl8_h353.bin` (raw in scatter) |
| `expdb` | `UFS_LU2` | `0x108000` | `0x8000000` | `NONE` (128 MiB log ring) |
| `vbmeta_a` | `UFS_LU2` | `0xe208000` | `0x800000` | `vbmeta.img` |
| `vbmeta_system_a` | `UFS_LU2` | `0xea08000` | `0x800000` | `vbmeta_system.img` |
| `vbmeta_vendor_a` | `UFS_LU2` | `0xf208000` | `0x800000` | `vbmeta_vendor.img` |
| `boot_a` | `UFS_LU2` | `0x37000000` | `0x4000000` | `boot.img` |
| `super` | `UFS_LU2` | `0x6e000000` | `0x277b9a000` | `super.img` (sparse) |
| `tranfs` | `UFS_LU2` | `0x2e5d9a000` | `0x13266000` | `tranfs.img` (sparse) |
| `userdata` | `UFS_LU2` | `0x2f9000000` | `0xc0000000` | `userdata.img` (sparse) |

The scatter also contains `efuse` entries in both `EMMC_USER` (`efuse.img`,
`0x49200000`, `0x80000`) and `UFS_LU2` (`efuse.img`, downloadable), plus
many `EMMC_USER` copies of the same partition names. The storage filter
keeps `kl8rescue` on the UFS set, and `NEVER_WRITE_PARTITIONS`
(`efuse`, `seccfg`) removes those names from `download_entries()` and
`select_entries()` entirely. Consequences:

- `all` and `full` presets resolve to the remaining 28/27 UFS downloadable
  entries and never include `efuse` or `seccfg`;
- an explicit `flash efuse` or `flash-file efuse ...` is refused with
  `partition 'efuse' is never written by kl8rescue`;
- `precheck_entries`/`validate_flash_entry` reject the names even if an
  entry object is constructed directly.

`preflight` reports 29 downloadable UFS entries from the scatter and
validates the 28 flashable ones, printing `(1 never-write excluded: efuse)`;
it does not fail on the excluded entry. `all` resolves to 28 partitions and
`full` to 27 (all except `userdata`).

### Sparse images

`super.img`, `tranfs.img` and `userdata.img` are Android sparse images
(magic `0xED26FF3A`). SP Flash Tool expands them as needed. This KL8 DA2's
`WRITE-FLASH` path does **not** accept the sparse container (its space
check rejects it), so `kl8rescue` expands them offline:

| Partition | Sparse file | Expanded size |
|---|---|---|
| `super` | 6,409,013,128 B | `0x277b9a000` = 10,598,588,416 B (~9.87 GiB) |
| `tranfs` | 1,573,012 B | `0x13266000` = 321,282,048 B (~306 MiB) |
| `userdata` | 9,687,388 B | `0xc0000000` = 3,221,225,472 B (3 GiB) |

Total raw cache requirement: ~13.2 GiB in `work/raw` (preflight reports
13486 MiB for this stock package). The cache is validated by a `.json`
sidecar (source path, size, mtime_ns, raw size) so it can be reused across
runs without re-expanding. Dry runs do not create the raw files.

---

## 4. Preloader files in the package

Four files exist at the package root:

| File | Size | SHA-256 prefix | Kind |
|---|---|---|---|
| `preloader_kl8_h353.bin` | 397,236 | `7f22af4b6ef955dd` | raw payload (`MMM\x01`), referenced by scatter |
| `preloader_raw.img` | 397,236 | `7f22af4b6ef955dd` | same raw payload |
| `preloader_ufs.img` | 401,332 | `529d1cfb2d481a05` | `UFS_BOOT` wrapper |
| `preloader.img` | 401,332 | `529d1cfb2d481a05` | identical wrapper |
| `preloader_emmc.img` | 401,332 | `529d1cfb2d481a05` | identical wrapper |

`kl8rescue` takes the scatter's raw file name but plans the wrapped file
instead (`PRELOADER_WRAP_CANDIDATES = preloader_ufs.img, preloader.img,
preloader_emmc.img`, first valid wins). The wrapped file is 4,096 bytes
longer: header at `0`, raw payload at `0x1000`. `preflight` additionally
confirms `payload_sha256` of the wrapper equals the raw preloader hash.

---

## 5. Checksums and package variants

### `scatter_checksum.xml`

29 `<file>` entries with `chk_method="ADD"` and 32-bit checksums. Examples:

```xml
<file name="preloader_kl8_h353.bin" chk_method="ADD" checksum="0x71b13246"/>
<file name="vbmeta.img" chk_method="ADD" checksum="0x509e795c"/>
<file name="super.img" chk_method="ADD" checksum="0x5bc5f1f"/>
<file name="tranfs.img" chk_method="ADD" checksum="0xf12e9843"/>
<file name="userdata.img" chk_method="ADD" checksum="0xe678ec92"/>
```

`preloader_kl8_h353.bin` appears twice because the scatter references it
for both `preloader` and `preloader_backup`. SP Flash Tool consults this
file and refuses modified images unless the checksum file is removed (the
port guides recommend deleting `scatter_checksum.xml` when swapping
`super.img`/`vbmeta.img` for SP Flash Tool). `kl8rescue` ignores this file
and instead verifies its own hard gates (wrapped preloader, AVB0,
partition table match, LU bounds).

### `version.csv` and `India\`

```
ver_id,ver_text,...,scatter file,checksum,super,logo,tkv,userdata,md1img,vbmeta
0,Base,...,Android_scatter.xml,scatter_checksum.xml,super.img,...
111,India,...,India\India_scatter.xml,India\scatter_checksum.xml,India\super.img,...
```

`India\` is a variant with its own scatter, checksum list and images.
Notable differences verified by hash:

- `India\super.img` is 1,295,098,504 bytes (sha256 `c8779945cfb50891...`),
  much smaller than the base 6.4 GB sparse file.
- `India\vbmeta.img` is 12,288 bytes but sha256 `7849152221bcc6d9...`,
  different from base stock `bb0a8b6d6299c94a...`.
- `India\tool_custom.ini` carries the same build prefix text.

The stock base package is the reference for all known-good hashes in
`constants.py` and tests. If you use the India variant, run `preflight`
and `vbmeta-check` against those files before planning any flash; the
pinned stock hash checks will flag the difference by design.

---

## 6. Console invocation (`run-spft-flash.ps1`)

A small helper script of this shape automates SP Flash Tool V6 (fill in your
own tool and firmware paths):

```powershell
param(
  [string]$Exe = "<SP Flash Tool dir>\SPFlashToolV6.exe",
  [string]$FlashXml = "<stock-firmware-dir>\download_agent\flash.xml",
  [string]$Auth = "<path-to-working-auth>\v5_auth",
  [string]$Port = "COM5",
  [string]$Operation = "download",
  ...
)
```

It builds:

```
SPFlashToolV6.exe -f "<...>\download_agent\flash.xml" -a "<auth file>" -c download -p COM5 [-b]
```

- `-f` `flash.xml` (which points at `DA_BR.bin` and
  `../MT6835_Android_scatter.xml`)
- `-a` auth file
- `-c` operation (`download`; `-b` appended when `-Reboot` is given)
- `-p` COM port

The script waits for the COM port to appear in
`HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`, launches SPFT with that working
directory, then tails the newest log directory under the SPFT exe folder
matching `*pft-logs*` looking for `QT_FLASH_TOOL_V6.log` (the log root name
had been mangled by an earlier `option.ini` edit, hence the wildcard).
Progress lines are filtered by keywords (`SLA`, `AUTH`, `error`, `fail`,
`partition`, `write`, `verify`, `checksum`, `reboot`, ...). Status lines are
appended to `spft-run.status`.

### The wrong auth file

The script default `-a` points at
`dl\auth_sv5\auth_sv5.auth` (2,256 bytes, sha256 `8ce039f2c1b563c0...`).
That blob is unrelated (Lenovo `auth_sv5.auth` lineage) and is the known
wrong auth for this device. The blob that passed on the KL8 is
`v5_auth` (2,272 bytes, sha256
`77f94383be2698f2a17a3ec4b4d16a28afc0666e56df646e4f7cc9d396566a32`),
stored locally as `kl8rescue/assets/v5_auth` (not distributed in the
repository; see `kl8rescue/assets/README.md`). Do not reuse the Lenovo auth
file, and do not point `-a` at it.

---

## 7. Why `kl8rescue` exists alongside SP Flash Tool

SP Flash Tool is a black box with its own DA/auth handling, checksum
enforcement and GUI. What it does not give:

- a reproducible, inspectable recovery chain;
- offline preflight of image safety (wrapped preloader, AVB self-hash);
- fail-closed partition table and LU bound checks before every write;
- block-A READ-FLASH verification, dumps, expdb decoding;
- an offline-tested DA2 SLA bypass with Unicorn proof.

`kl8rescue` reproduces the parts that matter for recovery with the stock
DA1/DA2 and `v5_auth`, using the firmware package only as a data directory.
It keeps the same guardrails learned from the SPFT package:

| SPFT / package fact | `kl8rescue` handling |
|---|---|
| Scatter references raw preloader | Unconditional override to wrapped `preloader_ufs.img`; raw refused. |
| Sparse `super`/`tranfs`/`userdata` | Offline expansion + validated cache in `work/raw`. |
| `scatter_checksum.xml` blocks swapped images | Ignored; replaced by AVB0 + wrapped-preloader gates. |
| `efuse_enable=yes` / `efuse.img` in scatter | `efuse`/`seccfg` excluded from presets and explicit selection; refused at validation. |
| `India\vbmeta.img` differs from base | Stock-base hashes pinned; `vbmeta-check` reports before flash. |
| Wrong `auth_sv5.auth` in script | Only the local `v5_auth` asset (or explicit `--auth-file`) is used. |
| `-c download -p COM5` single port | One process per port, one serial handle per unlock chain. |
