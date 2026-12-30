"""Static configuration for the Tecno KL8 target.

Everything device/build specific lives here so a later port to another
Transsion MT6835 (or a different MT6835 OEM) only has to touch this file
plus the DA2 exploit constants in ``exploit.py`` and the local vendor assets.
"""

APP_NAME = "kl8rescue"
DISPLAY_NAME = "KL8 Rescue"
VERSION = "1.0.0"
TARGET_LABEL = "Tecno KL8 / MT6835 (Dimensity 6300) / UFS"

# ---------------------------------------------------------------------------
# Paths inside the package
# ---------------------------------------------------------------------------
import os as _os

PKG_DIR = _os.path.dirname(_os.path.abspath(__file__))
TOOL_ROOT = _os.path.dirname(PKG_DIR)
# Vendor binaries are not shipped in the source repository.  Point this at a
# directory with da1.bin, da2.bin and v5_auth to keep them out of the tree.
_ASSETS_ENV = _os.environ.get("KL8RESCUE_ASSETS_DIR", "").strip()
ASSETS_DIR = (
    _os.path.abspath(_os.path.expanduser(_ASSETS_ENV))
    if _ASSETS_ENV
    else _os.path.join(PKG_DIR, "assets")
)
DEFAULT_WORK_DIR = _os.path.join(TOOL_ROOT, "work")

DA1_FILE = _os.path.join(ASSETS_DIR, "da1.bin")
DA2_FILE = _os.path.join(ASSETS_DIR, "da2.bin")
AUTH_FILE = _os.path.join(ASSETS_DIR, "v5_auth")

# SHA-256 of the local vendor assets.  Verified on every start-up (fail closed).
ASSET_SHA256 = {
    "da1.bin": "f659304114a4f73dc585128c8f7bb887cc7f60beefd7483434c21179e669bb06",
    "da2.bin": "5a13cd978dfea00ec8c6bd95ecbdad1c9bf734a1083dd6903bc1c0c50774164c",
    "v5_auth": "77f94383be2698f2a17a3ec4b4d16a28afc0666e56df646e4f7cc9d396566a32",
}

# Shellcode for the DA2 overflow (assembled from kl8_da2_shellcode.py).
# Stage 1 = 12 ARM words, lives directly after the 4-word forged chunk header.
STAGE1 = bytes.fromhex(
    "80508de2"  # add  r5, sp, #0x80
    "0100a0e3"  # mov  r0, #1
    "0c0006e5"  # str  r0, [r6, #-0xc]        ; SLA_OK (0x400651b0) = 1
    "0c1086e2"  # add  r1, r6, #0xc           ; r1 = S = 0x400651c8
    "0100a0e1"  # mov  r0, r1
    "01248ae2"  # add  r2, sl, #0x1000000     ; fresh chunk C = cmdbuf + 16 MiB
    "0132a0e3"  # mov  r3, #0x10000000        ; 256 MiB
    "0b0082e8"  # stm  r2, {r0, r1, r3}
    "002081e5"  # str  r2, [r1]
    "042081e5"  # str  r2, [r1, #4]
    "011b8ae2"  # add  r1, sl, #0x400         ; stage 2 at cmd buffer + 0x400
    "11ff2fe1"  # bx   r1
)
# Stage 2 = 7 ARM words, placed after the XML NUL in the command buffer.
STAGE2 = bytes.fromhex(
    "f04d2de9"  # push {r4,r5,r6,r7,r8,sl,fp,lr}
    "200402e3"  # movw r0, #0x2420
    "000044e3"  # movt r0, #0x4000
    "30ff2fe1"  # blx  r0                     ; 0x40002420 = install block A
    "0090a0e3"  # mov  sb, #0                 ; r9 = 0 -> handler looks successful
    "f04dbde8"  # pop  {r4,r5,r6,r7,r8,sl,fp,lr}
    "1eff2fe1"  # bx   lr
)
STAGE1_SHA256 = "23ed3318bfaede86ef26eff0f174a49e2f41bbfff516a9191b76928b99a84bfb"
STAGE2_SHA256 = "9f80dbe1a577304fe631d98f0d60e3a6bc5240cc31046094fcb2ef7bd3c3c6d9"

# ---------------------------------------------------------------------------
# Known-good / known-bad hashes for KL8 stock firmware (informational guards)
# ---------------------------------------------------------------------------
KNOWN_STOCK_VBMETA_SHA256 = "bb0a8b6d6299c94a11c5eb248a040cc2bb775fde88053ffee4b14fee1ca48b3c"
KNOWN_BAD_PORT_VBMETA_SHA256 = "307ef1605427386f18af9656dd3887a51a250fe45beaec76bb93dd98f05259e7"
KNOWN_STOCK_PRELOADER_UFS_SHA256 = "529d1cfb2d481a0524f4515dd0c444bd6c911a8f5c255c95f0b2df040e0bb4db"

# ---------------------------------------------------------------------------
# USB identities
# ---------------------------------------------------------------------------
VID_MTK = 0x0E8D
PID_PRELOADER = 0x2000
PID_BROM = 0x0003
PID_DA = 0x2001
PIDS_DA = (PID_DA, PID_BROM)  # DA VCOM + DA2-over-USB (same PID as BROM!)
HW_CODE = b"\x12\x09"         # MT6835 BROM hw code (0x1209)
HW_CODE_FULL = b"\x12\x09\x00\x00"

# ---------------------------------------------------------------------------
# BROM / preloader protocol constants
# ---------------------------------------------------------------------------
DA1_ADDR = 0x02000000
DA1_SIGLEN = 0x100
DA2_ADDR = 0x40000000
DA2_SIGLEN = 0x100

USBDL_ADDR = 0x1001A080
USBDL_DISABLED = 0x444CFFFC
USBDL_ENABLE = 0x444CFFFD
WDT_BASE = 0x1C007000
WDT_MODE = 0x1C007000
WDT_INTERVAL = 0x1C007008
WDT_RESET = 0x1C007014
WDT_NR2 = 0x1C007024
WDT_LATCH = 0x1C007048

# ---------------------------------------------------------------------------
# DA2 SLA bypass constants (specific to the KL8 stock DA2, see exploit.py)
# ---------------------------------------------------------------------------
XML_PAD_LEN = 179
FRAME_LEN = 0x41C
CHUNK_LEN = 0x40
DPC_CB_M4 = 0x400650E8
SENTINEL = 0x400651C8
SLA_OK_ADDR = 0x400651B0
SLA_R6 = 0x400651BC
BLOCK_A_INSTALLER = 0x40002420
FAKE_MERGED_LEN_WORD = 0xE19FFFF0
BRANCH_WORD = 0xEA000002
STAGE2_OFF = 0x400
BOOT_CHUNK = 0x400
FLASH_MEM_TAG = 0x8000000

# ---------------------------------------------------------------------------
# Flashing / verify constants
# ---------------------------------------------------------------------------
FLASH_CHUNK_DEFAULT = 0x10000
FLASH_PROGRESS_STEP = 0x400000
FLASH_SEG_MAX = 0x4000000  # per WRITE-FLASH command; bigger breaks the stock DA check
VERIFY_SLICE = 0x10000
VERIFY_ALIGN = 0x1000
VERIFY_SAVE_MAX = 0x4000000
VERIFY_PROGRESS_STEP = 0x4000000

SPARSE_MAGIC = 0xED26FF3A
AVB_MAGIC = b"AVB0"
UFS_BOOT_MAGIC = b"UFS_BOOT"
MMM_MAGIC = b"MMM\x01"  # first bytes of the raw MTK preloader payload

# ---------------------------------------------------------------------------
# Firmware / scatter layout
# ---------------------------------------------------------------------------
SCATTER_FILENAME = "MT6835_Android_scatter.txt"
FLASH_XML_RELPATH = _os.path.join("download_agent", "flash.xml")
FLASH_XML_PROJECT_PREFIX = "kl8"  # <project>kl8_h353</project>
PRELOADER_PARTITIONS = ("preloader", "preloader_backup")
# Hard exclusion from every write path (presets, explicit names, flash-file,
# precheck).  The stock scatter marks efuse as downloadable; writing it is
# never allowed.
NEVER_WRITE_PARTITIONS = ("efuse", "seccfg")
# Wrapped UFS preloader candidates, in preference order.  All three are
# byte-identical in the KL8 stock package; any valid UFS_BOOT container works.
PRELOADER_WRAP_CANDIDATES = ("preloader_ufs.img", "preloader.img", "preloader_emmc.img")
PRELOADER_RAW_CANDIDATES = ("preloader_kl8_h353.bin", "preloader_raw.img")
PRELOADER_UFS_HEADER_LEN = 0x1000

REGION_XML = {
    "EMMC_BOOT1": "EMMC-BOOT1",
    "EMMC_BOOT2": "EMMC-BOOT2",
    "EMMC_USER": "EMMC-USER",
    "UFS_LU0": "UFS-LUA0",
    "UFS_LU1": "UFS-LUA1",
    "UFS_LU2": "UFS-LUA2",
    "UFS_LU3": "UFS-LUA3",
}
PT_REGIONS = ("EMMC-USER", "UFS-LUA2")  # regions where READ-PARTITION-TABLE applies
USER_REGION_BY_STORAGE = {"ufs": "UFS-LUA2", "emmc": "EMMC-USER"}

# Flash presets.  Names are scatter partition names (the _a slot set is active
# on this virtual-A/B device; there is no _b data worth flashing).
PRESETS = {
    "preloader": ["preloader", "preloader_backup"],
    "vbmeta": ["vbmeta_a", "vbmeta_system_a", "vbmeta_vendor_a"],
    "bootchain": [
        "vbmeta_a", "vbmeta_system_a", "vbmeta_vendor_a",
        "boot_a", "vendor_boot_a", "init_boot_a", "dtbo_a",
    ],
    # "full" is everything downloadable except userdata (keeps data); "all"
    # additionally writes userdata.  Both resolve against the scatter.
    "full": ["@all-downloadable-except=userdata"],
    "all": ["all"],
}

# Chrome of the DA -> host MEM:// hints used by GET-HW-INFO / READ-PARTITION-TABLE.
XML_HWINFO_MEM = 0x7FE83C138700
XML_PT_MEM = 0x7FE83C538720
XML_MEM_LEN = 0x200000
