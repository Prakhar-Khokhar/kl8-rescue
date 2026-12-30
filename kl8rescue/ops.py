"""High-level operations shared by the CLI and the TUI.

Each function here is self-contained, logs through ``logger`` and returns a
plain dict/boolean so both front-ends stay thin.  Front-end code never talks
to the device directly; it calls into ``ops`` (which uses ``session``,
``flash``, ``checks`` ...).
"""

import hashlib
import os
import shutil
import struct
import tempfile

from . import brom
from .asset_io import asset_status
from .checks import (
    check_preloader_raw,
    check_preloader_wrapped,
    check_vbmeta,
    decode_expdb,
    format_preloader_report,
    format_vbmeta_report,
)
from .constants import (
    FLASH_XML_PROJECT_PREFIX,
    FLASH_XML_RELPATH,
    KNOWN_BAD_PORT_VBMETA_SHA256,
    KNOWN_STOCK_PRELOADER_UFS_SHA256,
    KNOWN_STOCK_VBMETA_SHA256,
    NEVER_WRITE_PARTITIONS,
    PRELOADER_PARTITIONS,
    PRELOADER_RAW_CANDIDATES,
    PRELOADER_WRAP_CANDIDATES,
    PRESETS,
    SCATTER_FILENAME,
    SPARSE_MAGIC,
    TOOL_ROOT,
)
from .da import get_field, xml_cmd_raw
from .exploit import (
    EXPLOIT_LAYOUT,
    build_policy_xml,
    load_exploit_artifacts,
    validate_exploit_artifacts,
)
from .flash import (
    flash_entries,
    get_hw_info,
    get_pt_parts,
    hw_lu_sizes,
    new_cache,
    parse_verify_resume,
    verify_entries,
)
from .logger import log, log_path
from .scatter import (
    apply_preloader_override,
    expand_sparse_entries,
    filter_storage,
    find_wrapped_preloader,
    format_entry_line,
    parse_scatter,
    select_entries,
    sparse_cache_bytes_needed,
    sparse_expanded_size,
    validate_flash_entry,
)
from .session import Kl8Session, file_sha256, verify_bundled_assets
from .unsparse import is_sparse_image, unsparse

VBMETA_STOCK_NAMES = ("vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _tag(text, name):
    return get_field(text, name)


def firmware_path(cfg, firmware=None):
    return os.path.abspath(firmware or cfg.firmware or "")


def scatter_path_for(fw):
    return os.path.join(fw, SCATTER_FILENAME)


def expand_preset_tokens(specs):
    """Replace preset names (vbmeta, bootchain, full, ...) with partition specs."""
    out = []
    for spec in specs or []:
        for tok in str(spec).split(","):
            t = tok.strip()
            if not t:
                continue
            if t in PRESETS:
                out.extend(PRESETS[t])
            else:
                out.append(t)
    return out


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
def preflight(cfg, firmware=None, write_report=True):
    """Offline validation of firmware directory + local vendor assets.

    Returns ``{"ok": bool, "checks": [(level, msg)], "firmware": ...}`` where
    level is ``PASS`` / ``FAIL`` / ``INFO``.  Never touches a serial port.
    """
    fw = firmware_path(cfg, firmware)
    checks = []

    def add(level, msg):
        checks.append((level, msg))

    add("INFO", f"firmware directory: {fw}")
    if not fw or not os.path.isdir(fw):
        add("FAIL", f"firmware directory not found: {fw}")
        result = {"ok": False, "checks": checks, "firmware": fw}
        _write_preflight_report(cfg, result, write_report)
        return result

    # -- local vendor assets ----------------------------------------------
    for problem in verify_bundled_assets():
        add("FAIL", problem)
    if not any(lvl == "FAIL" and "asset" in msg for lvl, msg in checks):
        add("PASS", "local assets (da1.bin, da2.bin, v5_auth, staged shellcode) verified")

    # -- flash.xml ---------------------------------------------------------
    flash_xml = os.path.join(fw, FLASH_XML_RELPATH)
    if not os.path.isfile(flash_xml):
        add("FAIL", f"missing {FLASH_XML_RELPATH}")
    else:
        text = open(flash_xml, encoding="utf-8", errors="replace").read()
        project = _tag(text, "project").strip()
        sec = _tag(text, "security_version").strip()
        keyv = _tag(text, "key_version").strip()
        authv = _tag(text, "tran_auth_version").strip()
        dagent = _tag(text, "dagent").strip()
        if project.lower().startswith(FLASH_XML_PROJECT_PREFIX):
            add("PASS", f"flash.xml project={project} security={sec} key={keyv} auth={authv} da={dagent}")
        else:
            add("FAIL", f"flash.xml project {project!r} does not start with {FLASH_XML_PROJECT_PREFIX!r}")

    # -- scatter -----------------------------------------------------------
    scatter_path = scatter_path_for(fw)
    entries = []
    if not os.path.isfile(scatter_path):
        add("FAIL", f"scatter missing: {scatter_path}")
    else:
        try:
            entries = parse_scatter(scatter_path)
        except Exception as exc:  # noqa: BLE001
            add("FAIL", f"scatter parse failed: {type(exc).__name__}: {exc}")
            entries = []
        if entries:
            ufs = filter_storage(entries, "ufs")
            dl = [e for e in ufs if e.is_download and e.file_name and e.file_name.upper() != "NONE"]
            add("PASS", f"scatter parsed: {len(entries)} entries, {len(ufs)} UFS, {len(dl)} downloadable UFS")
        elif os.path.isfile(scatter_path):
            add("FAIL", "scatter has no usable entries")

    # -- wrapped + raw preloader ------------------------------------------
    wrap_path, wrap_info = find_wrapped_preloader(fw)
    if wrap_path:
        note = ""
        if wrap_info["sha256"] == KNOWN_STOCK_PRELOADER_UFS_SHA256:
            note = " (known stock hash)"
        add(
            "PASS",
            f"wrapped preloader: {os.path.basename(wrap_path)} size={wrap_info['size']} "
            f"payload={wrap_info['payload_size']:#x} sha256={wrap_info['sha256'][:16]}...{note}",
        )
    else:
        add(
            "FAIL",
            "no valid wrapped preloader in firmware "
            f"({', '.join(PRELOADER_WRAP_CANDIDATES)}); raw preloader cannot be flashed",
        )
    raw_info = None
    for name in PRELOADER_RAW_CANDIDATES:
        rp = os.path.join(fw, name)
        if os.path.isfile(rp):
            raw_info = check_preloader_raw(rp)
            if raw_info["ok"]:
                add("INFO", f"raw preloader: {name} size={raw_info['size']} sha256={raw_info['sha256'][:16]}...")
                if wrap_info and wrap_info.get("payload_sha256") == raw_info["sha256"]:
                    add("PASS", "wrapped preloader payload equals raw preloader image")
                elif wrap_info:
                    add("INFO", "wrapped preloader payload differs from the raw scatter preloader")
            break

    # -- vbmeta images -----------------------------------------------------
    for name in VBMETA_STOCK_NAMES:
        p = os.path.join(fw, name)
        if not os.path.isfile(p):
            add("FAIL", f"missing vbmeta image: {name}")
            continue
        info = check_vbmeta(p)
        if info["ok"]:
            note = ""
            if info["sha256"] == KNOWN_STOCK_VBMETA_SHA256:
                note = " (known stock hash)"
            add("PASS", f"{name}: AVB valid, flags=0, alg={info['algorithm_name']}, sha256={info['sha256'][:16]}...{note}")
        else:
            add("FAIL", f"{name}: AVB check failed: {info['reason']}")
        if info["sha256"] == KNOWN_BAD_PORT_VBMETA_SHA256:
            add("INFO", f"{name}: matches the known flags=3 experiment build (do not flash)")

    # -- every downloadable entry -----------------------------------------
    ufs = filter_storage(entries, "ufs") if entries else []
    dl_all = [e for e in ufs if e.is_download and e.file_name and e.file_name.upper() != "NONE"]
    excluded = [e.name for e in dl_all if e.name.lower() in NEVER_WRITE_PARTITIONS]
    # Never-write partitions (efuse/seccfg) are present in the package layout
    # but are not flash candidates; skip their image validation here.
    dl = [e for e in dl_all if e.name.lower() not in NEVER_WRITE_PARTITIONS]
    missing = 0
    bad = 0
    sparse_notes = []
    for e in dl:
        if e.name in PRELOADER_PARTITIONS:
            # Will be substituted by the wrapped image; raw scatter image is optional.
            if not wrap_path:
                bad += 1
            continue
        if e.fsize <= 0:
            add("FAIL", f"missing image for {e.name}: {e.file_name}")
            missing += 1
            continue
        try:
            validate_flash_entry(e)
        except ValueError as exc:
            add("FAIL", str(exc))
            bad += 1
            continue
        if is_sparse_image(e.file_path):
            expanded = sparse_expanded_size(e.file_path)
            if expanded is None:
                add("FAIL", f"{e.name}: unreadable sparse header ({e.file_name})")
                bad += 1
            elif expanded > e.size:
                add("FAIL", f"{e.name}: expanded {expanded:#x} > partition {e.size:#x}")
                bad += 1
            else:
                sparse_notes.append(f"{e.name}={expanded:#x}")
    if dl and not missing and not bad:
        pass_note = ""
        if excluded:
            pass_note = (
                f" ({len(excluded)} never-write excluded: {', '.join(excluded)})"
            )
        add(
            "PASS",
            f"all {len(dl)} flashable downloadable UFS images present and within "
            f"partition bounds{pass_note}",
        )
    if sparse_notes:
        add("INFO", "sparse images to expand on flash: " + ", ".join(sparse_notes))

    # -- disk space for raw cache -----------------------------------------
    try:
        os.makedirs(cfg.raw_dir, exist_ok=True)
        need = sparse_cache_bytes_needed(dl, cfg.raw_dir)
        free = shutil.disk_usage(cfg.raw_dir).free
        if need > free:
            add("FAIL", f"raw cache needs {need / 1048576.0:.0f} MiB, only {free / 1048576.0:.0f} MiB free")
        elif need:
            add("PASS", f"raw cache needs {need / 1048576.0:.0f} MiB (free {free / 1048576.0:.0f} MiB)")
        else:
            add("PASS", f"raw cache empty or already built (free {free / 1048576.0:.0f} MiB)")
    except OSError as exc:
        add("FAIL", f"cannot use work dir {cfg.raw_dir}: {exc}")

    # -- optional known stock hashes --------------------------------------
    for name in VBMETA_STOCK_NAMES:
        p = os.path.join(fw, name)
        if os.path.isfile(p):
            sha = file_sha256(p)
            if name == "vbmeta.img" and sha.startswith("bb0a8b6d"):
                add("INFO", "vbmeta.img matches the known stock build")

    ok = not any(lvl == "FAIL" for lvl, _ in checks)
    result = {"ok": ok, "checks": checks, "firmware": fw, "entries": entries}
    _write_preflight_report(cfg, result, write_report)
    for lvl, msg in checks:
        log(f"  [{lvl}] {msg}" if lvl != "INFO" else f"  [info] {msg}")
    log("preflight: " + ("PASS" if ok else "FAIL"))
    return result


def _write_preflight_report(cfg, result, write_report):
    if not write_report:
        return
    try:
        os.makedirs(cfg.state_dir, exist_ok=True)
        path = os.path.join(cfg.state_dir, "preflight.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"firmware: {result.get('firmware', '')}\n")
            fh.write(f"result: {'PASS' if result['ok'] else 'FAIL'}\n")
            for lvl, msg in result["checks"]:
                fh.write(f"[{lvl}] {msg}\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# flash planning
# ---------------------------------------------------------------------------
def build_flash_plan(cfg, specs, firmware=None, prepare=True, storage="ufs"):
    """Resolve specs (presets + partition names) into prepared entries.

    ``prepare`` performs the two image swaps before anything touches the
    device: wrapped-preloader substitution and sparse -> raw expansion.
    Returns ``{"ok", "entries", "total_upload", "reason"}``.
    """
    fw = firmware_path(cfg, firmware)
    scatter_path = scatter_path_for(fw)
    if not os.path.isfile(scatter_path):
        return {"ok": False, "entries": [], "reason": f"scatter not found: {scatter_path}"}
    try:
        all_entries = parse_scatter(scatter_path)
        entries = filter_storage(all_entries, storage)
        tokens = expand_preset_tokens(specs)
        selected = select_entries(entries, tokens)
    except ValueError as exc:
        return {"ok": False, "entries": [], "reason": str(exc)}
    if not selected:
        return {"ok": False, "entries": [], "reason": "no partitions selected"}
    try:
        # Preloader substitution is cheap and always applied, including dry
        # runs: the raw scatter preloader must never even appear in a plan.
        for e in selected:
            if e.name in PRELOADER_PARTITIONS:
                apply_preloader_override(e, fw)
        if prepare:
            # Sparse expansion can write GiBs; skipped for dry runs.
            expand_sparse_entries(selected, cfg.raw_dir)
    except (ValueError, OSError) as exc:
        return {"ok": False, "entries": selected, "reason": str(exc)}
    total = sum((e.fsize + 511) & ~511 for e in selected if e.fsize > 0)
    return {"ok": True, "entries": selected, "total_upload": total, "reason": ""}


def prepare_single_file_entry(cfg, partition, file_path, firmware=None, storage="ufs"):
    """Build a one-entry plan that writes an arbitrary local file."""
    fw = firmware_path(cfg, firmware)
    path = os.path.abspath(file_path)
    if not os.path.isfile(path):
        return {"ok": False, "entries": [], "reason": f"file not found: {path}"}
    scatter_path = scatter_path_for(fw)
    if not os.path.isfile(scatter_path):
        return {"ok": False, "entries": [], "reason": f"scatter not found: {scatter_path}"}
    try:
        all_entries = parse_scatter(scatter_path)
        entries = filter_storage(all_entries, storage)
        selected = select_entries(entries, [partition])
    except ValueError as exc:
        return {"ok": False, "entries": [], "reason": str(exc)}
    if len(selected) != 1:
        return {"ok": False, "entries": [], "reason": f"expected one entry for {partition!r}"}
    e = selected[0]
    fsize = os.path.getsize(path)
    if fsize <= 0:
        return {"ok": False, "entries": [], "reason": f"empty file: {path}"}
    if e.name in PRELOADER_PARTITIONS:
        info = check_preloader_wrapped(path)
        if not info["ok"]:
            return {
                "ok": False,
                "entries": [],
                "reason": f"{e.name}: custom preloader must be a valid UFS_BOOT wrapper: {info['reason']}",
            }
    if is_sparse_image(path):
        cache = os.path.join(cfg.raw_dir, f"{e.name}_custom.raw")
        try:
            log(f"  custom file is sparse; expanding to {cache}")
            unsparse(path, cache)
        except (ValueError, OSError) as exc:
            return {"ok": False, "entries": [], "reason": f"sparse expand failed: {exc}"}
        path = cache
        fsize = os.path.getsize(path)
    if fsize > e.size:
        return {
            "ok": False,
            "entries": [],
            "reason": f"file {fsize:#x} exceeds partition {e.name} size {e.size:#x}",
        }
    e.file_path = path
    e.file_name = os.path.basename(path)
    e.fsize = fsize
    e.expanded_from_sparse = False
    return {"ok": True, "entries": [e], "total_upload": (fsize + 511) & ~511, "reason": ""}


def log_plan(entries, total):
    log(f"== flash plan ({len(entries)} partitions, upload {total / 1048576.0:.1f} MiB):")
    for e in entries:
        log(format_entry_line(e))


def run_flash(session, entries, cfg, verify=False, resume=None, force_vbmeta=False):
    """Flash prepared entries on an open session; optionally verify."""
    ok = flash_entries(
        session.da,
        entries,
        cfg.flash_chunk,
        cache=session.cache,
        state_dir=cfg.state_dir,
        force_vbmeta=force_vbmeta,
    )
    if not ok:
        return False
    if verify:
        if not verify_entries(session.da, entries, resume=resume or {}, dumps_dir=cfg.dumps_dir):
            log("verify FAILED (read-back mismatch)")
            return False
    return True


# ---------------------------------------------------------------------------
# offline check wrappers
# ---------------------------------------------------------------------------
def report_vbmeta(path):
    info = check_vbmeta(path)
    for line in format_vbmeta_report(info).splitlines():
        log(line)
    return info


def report_preloader(path, raw_only=False):
    if raw_only or not path.lower().endswith((".img",)):
        pass
    info = check_preloader_wrapped(path)
    if not info["ok"] and info["magic"] != "UFS_BOOT":
        raw = check_preloader_raw(path)
        for line in format_preloader_report(raw).splitlines():
            log(line)
        return raw
    for line in format_preloader_report(info).splitlines():
        log(line)
    return info


def decode_expdb_file(src, out_path=None):
    """Decode an expdb dump and log a summary."""
    if not out_path:
        base = os.path.splitext(os.path.basename(src))[0]
        out_path = os.path.join(os.path.dirname(os.path.abspath(src)), base + ".decoded.txt")
    log(f"expdb decode: {src} -> {out_path}")
    stats = decode_expdb(src, out_path)
    log(
        f"  size={stats['size']} runs={stats['runs']} clusters={stats['clusters']} "
        f"text={stats['text_bytes']} bytes"
    )
    if stats["markers"]:
        top = sorted(stats["markers"].items(), key=lambda kv: -kv[1])[:12]
        log("  markers: " + ", ".join(f"{k}={v}" for k, v in top))
    log(f"  saved {out_path}")
    return stats


# ---------------------------------------------------------------------------
# dump
# ---------------------------------------------------------------------------
def load_state_partitions(cfg):
    """Parse cached partition_table.xml into [(name, start, size)]."""
    path = os.path.join(cfg.state_dir, "partition_table.xml")
    if not os.path.isfile(path):
        return []
    from .da import parse_partition_table

    with open(path, "rb") as fh:
        return parse_partition_table(fh.read())


def dump_partition(session, cfg, partition, out=None, offset=0, length=0,
                   region=None, slice_len=0x10000):
    """Dump a partition (or region range) to ``work/dumps`` and hash it."""
    from .flash import dump_region

    if not partition:
        return {"ok": False, "reason": "partition name required"}
    parts = session.cache.get("parts") or []
    if not parts:
        parts = get_pt_parts(session.da, cache=session.cache, state_dir=cfg.state_dir)
    table = {name: (start, size) for name, start, size in parts}
    if partition not in table:
        return {"ok": False, "reason": f"partition {partition!r} not in DA partition table"}
    start, psize = table[partition]
    if offset < 0 or length < 0 or offset + length > psize:
        return {"ok": False, "reason": f"range outside partition {partition} (size {psize:#x})"}
    if length == 0:
        length = psize - offset
    if length <= 0:
        return {"ok": False, "reason": "empty dump range"}
    if not out:
        os.makedirs(cfg.dumps_dir, exist_ok=True)
        out = os.path.join(cfg.dumps_dir, f"{partition}_{offset:#x}_{length:#x}.bin")
    try:
        res = dump_region(
            session.da,
            region or "UFS-LUA2",
            start + offset,
            length,
            out,
            slice_len=slice_len,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "reason": f"dump failed: {type(exc).__name__}: {exc}"}
    res["ok"] = True
    res["partition"] = partition
    log(f"dump: saved {res['path']} {res['bytes']:#x} bytes sha256={res['sha256']}")
    return res


# ---------------------------------------------------------------------------
# selftest (fully offline, synthetic fixtures + local assets when present)
# ---------------------------------------------------------------------------
def _synthetic_sparse():
    """Build a tiny Android sparse v1 image with RAW/FILL/DONT_CARE/CRC chunks."""
    blk = 4096
    # 5 blocks: RAW(1), FILL(2), DONT_CARE(1), RAW(1)
    raw1 = bytes((i * 7 + 3) & 0xFF for i in range(blk))
    raw2 = bytes((i * 13 + 11) & 0xFF for i in range(blk))
    fill = b"\xDE\xAD\xBE\xEF"
    chunks = []
    chunks.append(struct.pack("<HHII", 0xCAC1, 0, 1, 12 + len(raw1)) + raw1)
    chunks.append(struct.pack("<HHII", 0xCAC2, 0, 2, 12 + 4) + fill)
    chunks.append(struct.pack("<HHII", 0xCAC3, 0, 1, 12))
    chunks.append(struct.pack("<HHII", 0xCAC4, 0, 1, 12 + 4) + b"\x00\x00\x00\x00")
    chunks.append(struct.pack("<HHII", 0xCAC1, 0, 1, 12 + len(raw2)) + raw2)
    header = struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28, 12, blk, 5, len(chunks), 0)
    expected = raw1 + fill * (2 * blk // 4) + b"\x00" * blk + raw2
    return header + b"".join(chunks), expected


def _synthetic_vbmeta(flags=0, corrupt_hash=False):
    # Layout matches AVB0 semantics: hash/signature offsets are relative to
    # the auth block, public-key offset is relative to the aux block.
    auth = 512
    aux = 256
    hdr = bytearray(256)
    hdr[0:4] = b"AVB0"
    struct.pack_into(">II", hdr, 4, 1, 0)
    struct.pack_into(">QQ", hdr, 12, auth, aux)
    struct.pack_into(">I", hdr, 28, 1)  # SHA256_RSA2048
    struct.pack_into(">QQ", hdr, 32, 0, 32)  # hash at auth start, 32 bytes
    struct.pack_into(">QQ", hdr, 48, 64, 256)  # signature fills 64..320 of auth
    struct.pack_into(">QQ", hdr, 64, 64, 192)  # public key at 64..256 of aux
    struct.pack_into(">QQ", hdr, 96, 0, 16)
    struct.pack_into(">Q", hdr, 112, 7)
    struct.pack_into(">I", hdr, 120, flags)
    struct.pack_into(">I", hdr, 124, 0)
    hdr[128:128 + 4] = b"test"
    auth_block = bytearray(auth)
    aux_block = bytes((i * 5 + 1) & 0xFF for i in range(aux))
    h = hashlib.sha256()
    h.update(bytes(hdr))
    h.update(aux_block)
    digest = h.digest()
    if corrupt_hash:
        digest = bytes([digest[0] ^ 0xFF]) + digest[1:]
    auth_block[0:32] = digest
    return bytes(hdr) + bytes(auth_block) + aux_block


def _synthetic_wrapped_preloader():
    payload = b"MMM\x01" + bytes((i * 3) & 0xFF for i in range(0x2000))
    header = bytearray(b"\xFF" * 0x1000)
    header[0:8] = b"UFS_BOOT"
    struct.pack_into("<III", header, 8, 0, 1, 0x1000)
    header[0x200:0x209] = b"BRLYT\x00\x00\x00\x01"
    return bytes(header) + payload


def selftest(cfg, firmware=None):
    """Run offline self-checks; returns True if every check passed."""
    results = []

    def check(name, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        results.append((name, ok, detail))
        log(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        return ok

    log("== selftest: assets")
    statuses = asset_status()
    bad_assets = [
        f"{row['name']} hash mismatch: {row['actual']} != {row['want']}"
        for row in statuses if row["present"] and not row["ok"]
    ]
    missing_assets = [row["name"] for row in statuses if not row["present"]]
    if bad_assets:
        check("asset binaries (da1.bin, da2.bin, v5_auth)", lambda: (False, "; ".join(bad_assets)))
    elif missing_assets:
        log(
            "  [SKIP] asset binaries: missing " + ", ".join(missing_assets)
            + " (see kl8rescue/assets/README.md or run 'kl8rescue assets import ...')"
        )
    else:
        check(
            "asset binaries (da1.bin, da2.bin, v5_auth)",
            lambda: (lambda p: (not p, "; ".join(p) or "all hashes/lengths match"))(verify_bundled_assets()),
        )

    def art_check():
        art = validate_exploit_artifacts()
        xml = build_policy_xml()
        return (
            len(art["frame"]) == 0x41C and len(art["chunk"]) == 0x40 and len(xml) <= 179,
            f"xml={len(xml)} frame={len(art['frame']):#x} chunk={len(art['chunk']):#x} "
            f"stage1={len(art['stage1']):#x} stage2={len(art['stage2']):#x} layout={EXPLOIT_LAYOUT['dp_cb_minus_4']:#x}",
        )

    check("exploit frame/chunk invariants", art_check)

    # unsparse round-trip
    def sparse_check():
        blob, expected = _synthetic_sparse()
        with tempfile.TemporaryDirectory(prefix="kl8selftest_") as td:
            src = os.path.join(td, "synthetic.img")
            dst = os.path.join(td, "synthetic.raw")
            with open(src, "wb") as fh:
                fh.write(blob)
            meta = unsparse(src, dst)
            got = open(dst, "rb").read()
            ok = got == expected and meta["raw_size"] == len(expected)
            return ok, f"raw={len(got):#x} expected={len(expected):#x}"
    check("sparse -> raw round-trip (RAW/FILL/DONT_CARE/CRC32)", sparse_check)

    # vbmeta synthetic
    def vb_check():
        with tempfile.TemporaryDirectory(prefix="kl8selftest_") as td:
            good = os.path.join(td, "good.img")
            badf = os.path.join(td, "flags3.img")
            badh = os.path.join(td, "badhash.img")
            open(good, "wb").write(_synthetic_vbmeta(0))
            open(badf, "wb").write(_synthetic_vbmeta(3))
            open(badh, "wb").write(_synthetic_vbmeta(0, corrupt_hash=True))
            r_good = check_vbmeta(good)
            r_flags = check_vbmeta(badf)
            r_hash = check_vbmeta(badh)
            ok = r_good["ok"] and not r_flags["ok"] and not r_hash["ok"]
            return ok, f"valid={r_good['ok']} flags3={r_flags['ok']} badhash={r_hash['ok']}"
    check("AVB0 vbmeta: valid passes, flags=3 and bad hash fail", vb_check)

    # preloader synthetic
    def pre_check():
        with tempfile.TemporaryDirectory(prefix="kl8selftest_") as td:
            good = os.path.join(td, "wrap.img")
            rawf = os.path.join(td, "raw.bin")
            open(good, "wb").write(_synthetic_wrapped_preloader())
            open(rawf, "wb").write(b"MMM\x01" + b"\x00" * 0x2000)
            r_wrap = check_preloader_wrapped(good)
            r_bad = check_preloader_wrapped(rawf)
            r_raw = check_preloader_raw(rawf)
            ok = r_wrap["ok"] and not r_bad["ok"] and r_raw["ok"]
            return ok, f"wrapped={r_wrap['ok']} raw-as-wrapped={r_bad['ok']} raw={r_raw['ok']}"
    check("preloader: UFS_BOOT wrapper accepted, raw rejected as flash image", pre_check)

    # expdb synthetic
    def expdb_check():
        with tempfile.TemporaryDirectory(prefix="kl8selftest_") as td:
            src = os.path.join(td, "expdb.bin")
            out = os.path.join(td, "expdb.txt")
            blob = b"\x00" * 64 + b"Kernel panic - not syncing: test marker\n" + b"\x01\x02" * 8 + b"second run line here\n"
            open(src, "wb").write(blob)
            stats = decode_expdb(src, out)
            text = open(out, encoding="utf-8").read()
            ok = stats["clusters"] >= 1 and "Kernel panic" in text and "second run line" in text
            return ok, f"clusters={stats['clusters']} runs={stats['runs']}"
    check("expdb decoder clusters printable runs", expdb_check)

    # firmware preflight if configured
    fw = firmware or cfg.firmware
    if fw:
        log("== selftest: firmware preflight")
        res = preflight(cfg, firmware=fw)
        results.append(("firmware preflight", res["ok"], fw))
    else:
        log("== selftest: firmware preflight skipped (no firmware dir configured)")

    ok = all(r[1] for r in results)
    log("== selftest: " + ("PASS" if ok else "FAIL"))
    return ok
