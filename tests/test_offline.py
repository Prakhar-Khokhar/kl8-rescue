"""Offline unit tests for kl8rescue.

Run from the project root:

    python -m unittest discover -s tests -v

No device and no stock firmware are required.  Tests that use the real stock
firmware, the known patched vbmeta sample or the local vendor assets skip
automatically when those files are absent.  Override paths with
``KL8_TEST_FIRMWARE``, ``KL8_TEST_PATCHED_VBMETA`` and
``KL8RESCUE_ASSETS_DIR``.
"""

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from kl8rescue import asset_io, checks, constants, ops, scatter, unsparse  # noqa: E402
from kl8rescue.config import Config, resolve_work_dir  # noqa: E402
from kl8rescue.da import (  # noqa: E402
    get_field,
    parse_partition_table,
    xml_boot_to,
    xml_get_hw_info,
    xml_read_flash,
    xml_write_flash,
)
from kl8rescue.exploit import (  # noqa: E402
    build_policy_xml,
    build_stage_chunk,
    build_exploit_frame,
    validate_exploit_artifacts,
)
from kl8rescue.flash import precheck_entries  # noqa: E402
from kl8rescue.scatter import ScatterEntry, select_entries  # noqa: E402

FW = os.environ.get("KL8_TEST_FIRMWARE", "").strip()
PATCHED_VBMETA = os.environ.get("KL8_TEST_PATCHED_VBMETA", "").strip()


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def have_fw():
    return bool(FW) and os.path.isdir(FW) and os.path.isfile(os.path.join(FW, constants.SCATTER_FILENAME))


def have_assets():
    return all(
        os.path.isfile(path)
        for path in (constants.DA1_FILE, constants.DA2_FILE, constants.AUTH_FILE)
    )


def make_entry(name="vbmeta_a", file_path="", size=0x800000, offset=0,
               region="UFS_LU2", is_download=True, fsize=None, part_type="",
               file_name=None):
    if fsize is None:
        fsize = os.path.getsize(file_path) if file_path and os.path.isfile(file_path) else 0
    return ScatterEntry(
        index=0,
        name=name,
        region=region,
        region_xml=constants.REGION_XML[region],
        storage_kind="ufs",
        offset=offset,
        size=size,
        file_name=file_name if file_name is not None else (os.path.basename(file_path) if file_path else "x.img"),
        file_path=file_path,
        fsize=fsize,
        is_download=is_download,
        is_upgradable=is_download,
        storage="UFS",
        part_type=part_type,
        operation="",
    )


def synthetic_scatter(root):
    """Write a small scatter covering UFS + eMMC, downloadable + NONE."""
    img = os.path.join(root, "vbmeta.img")
    with open(img, "wb") as fh:
        fh.write(b"\x00" * 512)
    text = """# test scatter
- partition_index: SYS0
  partition_name: preloader
  file_name: preloader.bin
  is_download: true
  type: SV5_BL_BIN
  linear_start_addr: 0x0
  partition_size: 0x100000
  region: UFS_LU0
  storage: UFS
  operation_type: UPDATE
- partition_index: SYS1
  partition_name: vbmeta_a
  file_name: vbmeta.img
  is_download: true
  type: NORMAL_ROM
  linear_start_addr: 0x100000
  partition_size: 0x100000
  region: UFS_LU2
  storage: UFS
  operation_type: UPDATE
- partition_index: SYS2
  partition_name: userdata
  file_name: userdata.img
  is_download: true
  type: NORMAL_ROM
  linear_start_addr: 0x200000
  partition_size: 0x200000
  region: UFS_LU2
  storage: UFS
  operation_type: UPDATE
- partition_index: SYS3
  partition_name: boot_a
  file_name: boot.img
  is_download: true
  type: NORMAL_ROM
  linear_start_addr: 0x400000
  partition_size: 0x300000
  region: UFS_LU2
  storage: UFS
  operation_type: UPDATE
- partition_index: SYS4
  partition_name: cache
  file_name: NONE
  is_download: false
  type: NORMAL_ROM
  linear_start_addr: 0x700000
  partition_size: 0x100000
  region: UFS_LU2
  storage: UFS
  operation_type: UPDATE
- partition_index: SYS5
  partition_name: proinfo
  file_name: proinfo.img
  is_download: true
  type: NORMAL_ROM
  linear_start_addr: 0x0
  partition_size: 0x100000
  region: EMMC_USER
  storage: EMMC
  operation_type: UPDATE
"""
    path = os.path.join(root, constants.SCATTER_FILENAME)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def synthetic_sparse(bloat=False):
    blk = 4096
    raw1 = bytes((i * 7 + 3) & 0xFF for i in range(blk))
    raw2 = bytes((i * 13 + 11) & 0xFF for i in range(blk))
    fill = b"\xDE\xAD\xBE\xEF"
    chunks = [
        struct.pack("<HHII", 0xCAC1, 0, 1, 12 + len(raw1)) + raw1,
        struct.pack("<HHII", 0xCAC2, 0, 2, 12 + 4) + fill,
        struct.pack("<HHII", 0xCAC3, 0, 1, 12),
        struct.pack("<HHII", 0xCAC4, 0, 1, 12 + 4) + b"\x00" * 4,
        struct.pack("<HHII", 0xCAC1, 0, 1, 12 + len(raw2)) + raw2,
    ]
    header = struct.pack("<IHHHHIIII", constants.SPARSE_MAGIC, 1, 0, 28, 12, blk, 5, len(chunks), 0)
    expected = raw1 + fill * (2 * blk // 4) + b"\x00" * blk + raw2
    return header + b"".join(chunks), expected


def synthetic_vbmeta(flags=0, corrupt_hash=False):
    auth, aux = 512, 256
    hdr = bytearray(256)
    hdr[0:4] = b"AVB0"
    struct.pack_into(">II", hdr, 4, 1, 0)
    struct.pack_into(">QQ", hdr, 12, auth, aux)
    struct.pack_into(">I", hdr, 28, 1)
    struct.pack_into(">QQ", hdr, 32, 0, 32)
    struct.pack_into(">QQ", hdr, 48, 64, 256)
    struct.pack_into(">QQ", hdr, 64, 64, 192)
    struct.pack_into(">QQ", hdr, 96, 0, 16)
    struct.pack_into(">Q", hdr, 112, 7)
    struct.pack_into(">I", hdr, 120, flags)
    hdr[128:132] = b"test"
    auth_block = bytearray(auth)
    aux_block = bytes((i * 5 + 1) & 0xFF for i in range(aux))
    digest = hashlib.sha256(bytes(hdr) + aux_block).digest()
    if corrupt_hash:
        digest = bytes([digest[0] ^ 0xFF]) + digest[1:]
    auth_block[0:32] = digest
    return bytes(hdr) + bytes(auth_block) + aux_block


def synthetic_wrapped_preloader(payload=None):
    if payload is None:
        payload = b"MMM\x01" + bytes((i * 3) & 0xFF for i in range(0x2000))
    header = bytearray(b"\xFF" * 0x1000)
    header[0:8] = b"UFS_BOOT"
    struct.pack_into("<III", header, 8, 0, 1, 0x1000)
    header[0x200:0x209] = b"BRLYT\x00\x00\x00\x01"
    return bytes(header) + payload


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="kl8test_")
        self.td = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, data):
        path = os.path.join(self.td, name)
        mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
        with open(path, mode) as fh:
            fh.write(data)
        return path


class TestScatter(TempDirCase):
    def test_parse_and_filter(self):
        path = synthetic_scatter(self.td)
        entries = scatter.parse_scatter(path)
        self.assertEqual(len(entries), 6)
        self.assertEqual(entries[0].name, "preloader")
        self.assertTrue(entries[0].is_download)
        self.assertEqual(entries[0].region_xml, "UFS-LUA0")
        self.assertEqual(entries[4].file_name, "NONE")
        self.assertEqual(len(scatter.filter_storage(entries, "ufs")), 5)
        self.assertEqual(len(scatter.filter_storage(entries, "emmc")), 1)
        dl = scatter.download_entries(entries)
        self.assertEqual([e.name for e in dl], ["preloader", "vbmeta_a", "userdata", "boot_a", "proinfo"])
        # Missing image file yields fsize -1 for downloadable entries.
        self.assertEqual(entries[1].fsize, 512)
        self.assertEqual(entries[0].fsize, -1)

    def test_select_tokens(self):
        path = synthetic_scatter(self.td)
        entries = scatter.filter_storage(scatter.parse_scatter(path), "ufs")
        names = lambda sel: [e.name for e in sel]
        self.assertEqual(names(scatter.select_entries(entries, ["all"])),
                         ["preloader", "vbmeta_a", "userdata", "boot_a"])
        self.assertEqual(names(scatter.select_entries(entries, ["@all-downloadable-except=userdata"])),
                         ["preloader", "vbmeta_a", "boot_a"])
        # Case-insensitive, scatter order, dedup.
        self.assertEqual(names(scatter.select_entries(entries, ["BOOT_A", "vbmeta_a", "boot_a"])),
                         ["vbmeta_a", "boot_a"])
        self.assertEqual(names(scatter.select_entries(entries, ["vbmeta_a,userdata"])),
                         ["vbmeta_a", "userdata"])
        with self.assertRaises(ValueError):
            scatter.select_entries(entries, ["nope"])
        with self.assertRaises(ValueError):
            scatter.select_entries(entries, ["cache"])

    def test_presets(self):
        specs = ops.expand_preset_tokens(["vbmeta", "boot_a"])
        self.assertIn("vbmeta_a", specs)
        self.assertIn("boot_a", specs)
        self.assertEqual(ops.expand_preset_tokens(["preloader"]), ["preloader", "preloader_backup"])
        full = ops.expand_preset_tokens(["full"])
        self.assertTrue(any(t.startswith("@all-downloadable-except=") for t in full))

    def test_never_write_partitions_excluded(self):
        efuse = make_entry(name="efuse", file_path="x.img", fsize=512, size=0x80000)
        seccfg = make_entry(name="seccfg", file_path="x.img", fsize=512, size=0x800000)
        boot = make_entry(name="boot_a", file_path="x.img", fsize=512, size=0x4000000)
        for idx, e in enumerate((efuse, seccfg, boot)):
            e.index = idx
        entries = [efuse, seccfg, boot]
        self.assertTrue(efuse.is_download)
        self.assertEqual([e.name for e in scatter.download_entries(entries)], ["boot_a"])
        self.assertEqual([e.name for e in select_entries(entries, ["all"])], ["boot_a"])
        self.assertEqual(
            [e.name for e in select_entries(entries, ["@all-downloadable-except=userdata"])],
            ["boot_a"],
        )
        with self.assertRaises(ValueError):
            select_entries(entries, ["efuse"])
        with self.assertRaises(ValueError):
            select_entries(entries, ["SECCFG"])
        with self.assertRaises(ValueError):
            scatter.validate_flash_entry(efuse)

    def test_validate_entry_guards(self):
        good = make_entry(file_path=self.write("g.img", b"x" * 16), fsize=16)
        scatter.validate_flash_entry(good)
        with self.assertRaises(ValueError):
            scatter.validate_flash_entry(make_entry(name="nodl", is_download=False,
                                                    file_path=good.file_path, fsize=16))
        with self.assertRaises(ValueError):
            scatter.validate_flash_entry(make_entry(name="toobig", file_path=good.file_path,
                                                    fsize=16, size=8))
        with self.assertRaises(ValueError):
            scatter.validate_flash_entry(make_entry(name="resv", file_path=good.file_path,
                                                    fsize=16, offset=0xFFFF8000))

    def test_preloader_override(self):
        raw = self.write("preloader_raw.bin", b"MMM\x01" + b"\x00" * 0x2000)
        wrapped = self.write("preloader_ufs.img", synthetic_wrapped_preloader())
        e = make_entry(name="preloader", region="UFS_LU0", size=0x100000,
                       file_path=raw, fsize=os.path.getsize(raw), part_type="SV5_BL_BIN")
        scatter.apply_preloader_override(e, self.td)
        self.assertTrue(e.preloader_override)
        self.assertEqual(e.file_path, wrapped)
        self.assertEqual(e.fsize, os.path.getsize(wrapped))
        self.assertEqual(e.orig_file_name, "preloader_raw.bin")
        # No wrapped candidate -> refuse rather than return the raw image.
        empty = tempfile.mkdtemp(prefix="kl8empty_", dir=self.td)
        e2 = make_entry(name="preloader_backup", region="UFS_LU1", size=0x100000,
                        file_path=raw, fsize=os.path.getsize(raw))
        with self.assertRaises(ValueError):
            scatter.apply_preloader_override(e2, empty)


class TestUnsparse(TempDirCase):
    def test_roundtrip_and_meta(self):
        blob, expected = synthetic_sparse()
        src = self.write("sparse.img", blob)
        dst = os.path.join(self.td, "out.raw")
        meta = unsparse.unsparse(src, dst)
        self.assertEqual(read_bytes(dst), expected)
        self.assertEqual(meta["raw_size"], len(expected))
        self.assertEqual(unsparse.sparse_expanded_size(src), len(expected))
        self.assertTrue(scatter.cache_is_valid(dst, src, len(expected)))
        self.assertEqual(unsparse.load_meta(dst)["blk_sz"], 4096)
        # Missing cache file invalidates.
        self.assertFalse(scatter.cache_is_valid(dst + ".nope", src, len(expected)))

    def test_truncated_sparse_fails_cleanly(self):
        blob, _ = synthetic_sparse()
        src = self.write("bad.img", blob[:-8])
        dst = os.path.join(self.td, "bad.raw")
        with self.assertRaises(ValueError):
            unsparse.unsparse(src, dst)
        self.assertFalse(os.path.exists(dst))
        self.assertFalse(os.path.exists(dst + ".part"))

    def test_prepare_sparse_entry(self):
        blob, expected = synthetic_sparse()
        src = self.write("userdata.img", blob)
        e = make_entry(name="userdata", file_path=src, size=0x100000, fsize=len(blob))
        raw_dir = os.path.join(self.td, "raw")
        scatter.prepare_sparse_entry(e, raw_dir)
        self.assertTrue(e.expanded_from_sparse)
        self.assertEqual(e.fsize, len(expected))
        self.assertEqual(e.file_path, os.path.join(raw_dir, "userdata.raw"))
        self.assertEqual(read_bytes(e.file_path), expected)
        # Second pass reuses the cached raw file without rewriting it.
        mtime = os.path.getmtime(e.file_path)
        e2 = make_entry(name="userdata", file_path=src, size=0x100000, fsize=len(blob))
        scatter.prepare_sparse_entry(e2, raw_dir)
        self.assertEqual(os.path.getmtime(e.file_path), mtime)
        self.assertEqual(read_bytes(e2.file_path), expected)


class TestChecks(TempDirCase):
    def test_vbmeta_rules(self):
        good = checks.check_vbmeta_bytes(synthetic_vbmeta(0), "good")
        self.assertTrue(good["ok"], good)
        self.assertEqual(good["algorithm_name"], "SHA256_RSA2048")
        self.assertNotIn("note", good)
        flags = checks.check_vbmeta_bytes(synthetic_vbmeta(3), "flags3")
        self.assertFalse(flags["ok"])
        self.assertEqual(flags["flags"], 3)
        self.assertIn("HASHTREE_DISABLED", flags["flags_names"])
        badh = checks.check_vbmeta_bytes(synthetic_vbmeta(0, corrupt_hash=True), "badh")
        self.assertFalse(badh["ok"])
        self.assertFalse(badh["hash_ok"])
        short = checks.check_vbmeta_bytes(b"AVB0" + b"\x00" * 10, "short")
        self.assertFalse(short["ok"])
        magic = checks.check_vbmeta_bytes(b"NOPE" + b"\x00" * 300, "magic")
        self.assertFalse(magic["ok"])
        self.assertIn("bad magic", magic["reason"])

    @unittest.skipUnless(have_fw(), "stock firmware not present")
    def test_stock_and_patched_vbmeta(self):
        stock = os.path.join(FW, "vbmeta.img")
        info = checks.check_vbmeta(stock)
        self.assertTrue(info["ok"], info["reason"])
        self.assertEqual(info["sha256"], constants.KNOWN_STOCK_VBMETA_SHA256)
        self.assertNotIn("note", info)
        if PATCHED_VBMETA and os.path.isfile(PATCHED_VBMETA):
            bad = checks.check_vbmeta(PATCHED_VBMETA)
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["flags"], 3)
            self.assertEqual(bad["sha256"], constants.KNOWN_BAD_PORT_VBMETA_SHA256)

    def test_preloader_rules(self):
        wrap = self.write("wrap.img", synthetic_wrapped_preloader())
        raw = self.write("raw.bin", b"MMM\x01" + b"\x00" * 0x2000)
        iw = checks.check_preloader_wrapped(wrap)
        self.assertTrue(iw["ok"], iw)
        self.assertEqual(iw["payload_offset"], 0x1000)
        self.assertEqual(iw["payload_size"], 0x2004)
        self.assertTrue(iw["brlyt"])
        self.assertTrue(iw["payload_mmm"])
        self.assertFalse(checks.check_preloader_wrapped(raw)["ok"])
        ir = checks.check_preloader_raw(raw)
        self.assertTrue(ir["ok"])
        self.assertFalse(ir["wrapped"])
        # A wrapped file is not a raw payload.
        self.assertFalse(checks.check_preloader_raw(wrap)["ok"])

    @unittest.skipUnless(have_fw(), "stock firmware not present")
    def test_stock_preloader_files(self):
        wrap = os.path.join(FW, "preloader_ufs.img")
        raw = os.path.join(FW, "preloader_kl8_h353.bin")
        info = checks.check_preloader_wrapped(wrap)
        self.assertTrue(info["ok"], info)
        self.assertEqual(info["sha256"], constants.KNOWN_STOCK_PRELOADER_UFS_SHA256)
        rinfo = checks.check_preloader_raw(raw)
        self.assertTrue(rinfo["ok"])
        self.assertEqual(info["payload_sha256"], rinfo["sha256"])

    def test_expdb_decode(self):
        blob = (b"\x00" * 32 + b"Kernel panic - not syncing: test marker\n" +
                b"\x01\x02" * 16 + b"avb: vbmeta verification result ok\n")
        src = self.write("expdb.bin", blob)
        out = os.path.join(self.td, "expdb.txt")
        stats = checks.decode_expdb(src, out)
        self.assertGreaterEqual(stats["clusters"], 1)
        self.assertGreaterEqual(stats["runs"], 2)
        text = read_text(out)
        self.assertIn("Kernel panic", text)
        self.assertIn("markers:", text)
        self.assertEqual(stats["markers"].get("panic"), 1)


class TestExploitAndXml(unittest.TestCase):
    def test_artifacts(self):
        art = validate_exploit_artifacts()
        self.assertEqual(len(art["stage1"]), 0x30)
        self.assertEqual(len(art["stage2"]), 0x1C)
        self.assertEqual(len(art["chunk"]), 0x40)
        self.assertEqual(len(art["frame"]), 0x41C)
        self.assertEqual(art["raw_xml_len"], 176)
        self.assertEqual(len(art["chunk"].hex()), 0x80)
        start = struct.unpack_from("<IIII", art["chunk"], 0)
        self.assertEqual(start, (constants.BRANCH_WORD, constants.DPC_CB_M4,
                                 constants.SENTINEL, constants.FAKE_MERGED_LEN_WORD))
        self.assertEqual(art["frame"][constants.XML_PAD_LEN], 0)
        self.assertEqual(art["frame"][constants.STAGE2_OFF:], art["stage2"])
        self.assertEqual(len(build_policy_xml()), 176)
        self.assertEqual(build_stage_chunk(art["stage1"]), art["chunk"])
        self.assertEqual(build_exploit_frame(art["stage2"]), art["frame"])

    @unittest.skipUnless(have_assets(), "local vendor assets not installed")
    def test_asset_hashes(self):
        problems = ops.verify_bundled_assets()
        self.assertEqual(problems, [])

    def test_asset_import_rejects_mismatch(self):
        with tempfile.TemporaryDirectory(prefix="kl8assets_") as td:
            bad = os.path.join(td, "da1.bin")
            with open(bad, "wb") as fh:
                fh.write(b"not the stock DA1")
            copied, errors = asset_io.import_assets({"da1.bin": bad}, dest_dir=td)
            self.assertEqual(copied, [])
            self.assertTrue(any("hash mismatch" in e for e in errors))
            self.assertEqual(len(asset_io.verify_assets(dest_dir=td)), 3)

    def test_xml_builders(self):
        hw = xml_get_hw_info()
        self.assertIn("<command>CMD:GET-HW-INFO</command>", hw)
        self.assertIn(f"MEM://{hex(constants.XML_HWINFO_MEM)}", hw)
        wf = xml_write_flash("UFS-LUA2", 0x100000, 0x2000)
        self.assertIn("<partition>UFS-LUA2</partition>", wf)
        self.assertIn("<offset>0x100000</offset>", wf)
        self.assertIn(f"MEM://{hex(constants.FLASH_MEM_TAG)}:0x2000", wf)
        rf = xml_read_flash("UFS-LUA2", 0x200000, 0x10000)
        self.assertIn("<target_file>ROM_0</target_file>", rf)
        bt = xml_boot_to(constants.DA2_ADDR, 0x1000)
        self.assertIn("<command>CMD:BOOT-TO</command>", bt)
        self.assertIn(f"<at_address>{hex(constants.DA2_ADDR)}</at_address>", bt)
        self.assertEqual(get_field("<a>x</a>", "a"), "x")
        self.assertEqual(get_field("<a>x</a>", "b"), "")

    def test_parse_partition_table(self):
        xml = (b"<da><pt><name>boot_a</name><start>0x1000</start><size>0x2000</size></pt>"
               b"<pt><name>expdb</name><start>0x3000</start><size>0x4000</size></pt></da>")
        parts = parse_partition_table(xml)
        self.assertEqual(parts, [("boot_a", 0x1000, 0x2000), ("expdb", 0x3000, 0x4000)])


class TestPrecheck(TempDirCase):
    def test_vbmeta_flags3_refused_unless_forced(self):
        bad = self.write("vbmeta.img", synthetic_vbmeta(3))
        e = make_entry("vbmeta_a", file_path=bad)
        ok, problems = precheck_entries([e])
        self.assertFalse(ok)
        self.assertTrue(any("vbmeta check FAILED" in p for p in problems))
        ok2, problems2 = precheck_entries([e], force_vbmeta=True)
        self.assertTrue(ok2, problems2)

    def test_raw_preloader_always_refused(self):
        raw = self.write("raw.bin", b"MMM\x01" + b"\x00" * 0x2000)
        e = make_entry("preloader", region="UFS_LU0", file_path=raw, part_type="SV5_BL_BIN")
        ok, problems = precheck_entries([e], force_vbmeta=True)
        self.assertFalse(ok)
        self.assertTrue(any("UFS_BOOT" in p for p in problems))

    def test_wrapped_preloader_accepted(self):
        wrap = self.write("wrap.img", synthetic_wrapped_preloader())
        e = make_entry("preloader", region="UFS_LU0", file_path=wrap, part_type="SV5_BL_BIN")
        ok, problems = precheck_entries([e])
        self.assertTrue(ok, problems)

    def test_efuse_refused(self):
        e = make_entry("efuse", file_path=self.write("efuse.img", b"\x00" * 512),
                       fsize=512, size=0x80000)
        ok, problems = precheck_entries([e], force_vbmeta=True)
        self.assertFalse(ok)
        self.assertTrue(any("excluded from all writes" in p for p in problems))

    def test_validate_binary_hash_prefix(self):
        # The known-bad patched vbmeta hash is pinned; synthetic flags=3 is not.
        self.assertEqual(len(constants.KNOWN_BAD_PORT_VBMETA_SHA256), 64)


class TestConfigAndCli(TempDirCase):
    def test_config_roundtrip(self):
        cfg = Config(self.td)
        cfg.firmware = self.td
        cfg.port = "COM7"
        cfg.wait = 42.0
        cfg.flash_chunk = 0x4000
        cfg.save()
        loaded = Config.load(self.td)
        self.assertEqual(loaded.firmware, self.td)
        self.assertEqual(loaded.port, "COM7")
        self.assertEqual(loaded.wait, 42.0)
        self.assertEqual(loaded.flash_chunk, 0x4000)
        self.assertEqual(loaded.auth_file, "")

    def test_resolve_work_dir_env(self):
        old = os.environ.get("KL8RESCUE_HOME")
        os.environ["KL8RESCUE_HOME"] = self.td
        try:
            self.assertEqual(resolve_work_dir(None), os.path.abspath(self.td))
            self.assertEqual(resolve_work_dir(os.path.join(self.td, "x")),
                             os.path.abspath(os.path.join(self.td, "x")))
        finally:
            if old is None:
                os.environ.pop("KL8RESCUE_HOME", None)
            else:
                os.environ["KL8RESCUE_HOME"] = old

    def test_cli_selftest_subprocess(self):
        cmd = [sys.executable, "-m", "kl8rescue", "--work-dir", os.path.join(self.td, "work"), "selftest"]
        proc = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:])
        self.assertIn("selftest: PASS", proc.stdout)

    @unittest.skipUnless(have_fw(), "stock firmware not present")
    def test_cli_flash_dry_runs(self):
        py = sys.executable
        base = [py, "-m", "kl8rescue", "--work-dir", os.path.join(self.td, "work"), "--firmware", FW]
        r = subprocess.run(base + ["flash", "preloader", "--dry-run"], cwd=ROOT,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("preloader_ufs.img", r.stdout)
        self.assertNotIn("preloader_kl8_h353.bin fsize", r.stdout)
        r2 = subprocess.run(base + ["flash", "vbmeta", "--dry-run"], cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r2.returncode, 0, r2.stdout)
        self.assertIn("static precheck PASS", r2.stdout)

    def test_tui_imports_without_terminal(self):
        from kl8rescue import tui

        cfg = Config(self.td)
        app = tui.Tui(cfg)
        self.assertIn("KL8 Rescue", app.banner())
        self.assertEqual(app.session_label(), "offline")


if __name__ == "__main__":
    unittest.main()
