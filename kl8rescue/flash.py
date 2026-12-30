"""WRITE-FLASH / READ-FLASH engine for the exploited stock DA2.

Flashing protocol for one segment (all via the block A handlers installed by
the exploit):

    CMD:WRITE-FLASH  partition=<region xml> offset=<abs> source=MEM://tag:len
      -> CMD:FILE-SYS-OPERATION key=FILE-SIZE
      -> host OK@seg_len
      -> CMD:DOWNLOAD-FILE
      -> host OK@seg_len, DA OK
      -> per chunk (<= chunk_cap, capped by DA packet_length):
           host OK@0, DA OK, framed data chunk, DA OK
      -> CMD:END result=OK -> host OK -> CMD:START

Segments are capped at FLASH_SEG_MAX (128 MiB) because the stock DA's free
space check rejects larger single commands.  The last chunk is zero-padded to
512 bytes (upload_len), matching what the stock DA expects.

Verification reads the partition back with CMD:READ-FLASH in 64 KiB slices
and streams a byte-for-byte compare against the image (plus the zero pad).
Nothing is written until every entry passes the static checks, the VB meta
self-hash/flags rule (unless forced), the DA partition table check and the UFS
logical-unit bound check.
"""

import hashlib
import os
import time

from .checks import check_preloader_wrapped, check_vbmeta
from .constants import (
    FLASH_MEM_TAG,
    FLASH_PROGRESS_STEP,
    FLASH_SEG_MAX,
    PRELOADER_PARTITIONS,
    PT_REGIONS,
    VERIFY_ALIGN,
    VERIFY_PROGRESS_STEP,
    VERIFY_SAVE_MAX,
    VERIFY_SLICE,
)
from .da import (
    da2_request,
    get_field,
    parse_partition_table,
    xml_get_hw_info,
    xml_read_flash,
    xml_read_partition_table,
    xml_write_flash,
)
from .logger import log, mute, vlog
from .scatter import format_entry_line, validate_flash_entry


def new_cache():
    """Per-session cache for GET-HW-INFO and READ-PARTITION-TABLE blobs."""
    return {"hw": None, "pt": None, "parts": None}


# ---------------------------------------------------------------------------
# cached DA info
# ---------------------------------------------------------------------------
def get_hw_info(da, refresh=False, cache=None, state_dir=None):
    cache = cache if cache is not None else new_cache()
    if cache.get("hw") is None or refresh:
        hw = da2_request(da, xml_get_hw_info(), "GET-HW-INFO")
        if hw:
            cache["hw"] = hw
            if state_dir:
                try:
                    os.makedirs(state_dir, exist_ok=True)
                    with open(os.path.join(state_dir, "hwinfo.xml"), "wb") as fh:
                        fh.write(hw)
                except OSError:
                    pass
    return cache.get("hw") or b""


def get_pt_parts(da, refresh=False, cache=None, state_dir=None):
    """Return parsed ``[(name, start, size)]`` from READ-PARTITION-TABLE."""
    cache = cache if cache is not None else new_cache()
    if cache.get("parts") is None or refresh:
        log("== [pre-flash] READ-PARTITION-TABLE")
        pt = da2_request(da, xml_read_partition_table(), "READ-PARTITION-TABLE")
        if pt:
            cache["pt"] = pt
            cache["parts"] = parse_partition_table(pt)
            if state_dir:
                try:
                    os.makedirs(state_dir, exist_ok=True)
                    with open(os.path.join(state_dir, "partition_table.xml"), "wb") as fh:
                        fh.write(pt)
                except OSError:
                    pass
        else:
            log("  pre-flash READ-PARTITION-TABLE failed")
            cache["pt"] = b""
            cache["parts"] = []
    return cache.get("parts") or []


def hw_lu_sizes(hw):
    out = {}
    for i in range(4):
        v = get_field(hw, f"lua{i}_size").strip()
        if not v:
            continue
        try:
            out[f"UFS-LUA{i}"] = int(v, 0)
        except ValueError:
            pass
    return out


# ---------------------------------------------------------------------------
# static safety gate (runs before any WRITE-FLASH command is sent)
# ---------------------------------------------------------------------------
def precheck_entries(entries, force_vbmeta=False):
    """Validate every selected entry; return ``(ok, problems)``."""
    problems = []
    for e in entries:
        try:
            validate_flash_entry(e)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        if e.name in PRELOADER_PARTITIONS or e.part_type == "SV5_BL_BIN":
            info = check_preloader_wrapped(e.file_path)
            if not info["ok"]:
                problems.append(
                    f"{e.name}: preloader image is not a valid UFS_BOOT wrapper: "
                    f"{info['reason']}"
                )
        if e.name.startswith("vbmeta") and e.file_path.lower().endswith((".img", ".bin")):
            try:
                info = check_vbmeta(e.file_path)
            except OSError as exc:
                problems.append(f"{e.name}: cannot read vbmeta: {exc}")
                continue
            if not info["ok"]:
                if force_vbmeta:
                    log(
                        f"  WARNING: vbmeta check FAILED for {e.name} "
                        f"({info['reason']}); continuing because force is set"
                    )
                else:
                    problems.append(
                        f"{e.name}: vbmeta check FAILED ({info['reason']}); "
                        "refusing to write (use --force-vbmeta to override)"
                    )
    return (not problems), problems


# ---------------------------------------------------------------------------
# WRITE-FLASH
# ---------------------------------------------------------------------------
def _write_flash_segment(da, entry, seg_off, seg_len, chunk_cap, label, upload_len):
    fsize = entry.fsize
    xml = xml_write_flash(entry.region_xml, entry.offset + seg_off, seg_len, FLASH_MEM_TAG)
    da.xsend(xml)
    first = da.get_response()
    if first != "OK":
        log(f"   [{label}] write-flash rejected: {first!r}")
        return False

    cmd, res = da.get_command_result()
    if cmd != "CMD:FILE-SYS-OPERATION" or not isinstance(res, tuple):
        log(f"   [{label}] expected CMD:FILE-SYS-OPERATION, got {cmd!r} res={res!r}")
        if cmd == "CMD:END":
            da.ack()
            da.get_command_result()
        return False
    key, fpath = res
    if key != "FILE-SIZE":
        log(f"   [{label}] unexpected FILE-SYS key {key!r} path={fpath!r}")
        return False

    da.ack_value(seg_len)
    cmd, res = da.get_command_result()
    if cmd != "CMD:DOWNLOAD-FILE" or not isinstance(res, tuple):
        log(f"   [{label}] expected CMD:DOWNLOAD-FILE, got {cmd!r} res={res!r}")
        if cmd == "CMD:END":
            da.ack()
            da.get_command_result()
        return False
    _checksum, _info, _source, pkt_len = res

    da.ack_value(seg_len)
    resp = da.get_response()
    if "OK" not in resp:
        log(f"   [{label}] no OK after upload length ack: {resp!r}")
        return False

    step = min(chunk_cap, pkt_len) if pkt_len > 0 else chunk_cap
    if step <= 0:
        log(f"   [{label}] bad packet_length {pkt_len:#x}")
        return False
    if step % 4:
        step -= step % 4
    t0 = time.monotonic()
    pos = 0
    next_report = FLASH_PROGRESS_STEP
    with open(entry.file_path, "rb") as fh:
        while pos < seg_len:
            da.ack_value(0)
            resp = da.get_response()
            if "OK" not in resp:
                log(f"   [{label}] no OK for chunk ctl at {pos:#x}: {resp!r}")
                return False
            n = min(step, seg_len - pos)
            abs_pos = seg_off + pos
            if abs_pos < fsize:
                fh.seek(abs_pos)
                data = fh.read(min(n, fsize - abs_pos))
            else:
                data = b""
            if len(data) < n:
                data = data + b"\x00" * (n - len(data))
            da.xsend(data)
            resp = da.get_response()
            if "OK" not in resp:
                log(f"   [{label}] no OK after chunk at {abs_pos:#x} ({n:#x}): {resp!r}")
                return False
            pos += n
            if pos >= next_report or pos == seg_len:
                dt = max(time.monotonic() - t0, 1e-6)
                mbps = pos / dt / 1048576.0
                log(
                    f"   {entry.name}: {seg_off + pos:#x}/{upload_len:#x} "
                    f"({(seg_off + pos) * 100.0 / upload_len:.1f}%) {mbps:.2f} MiB/s"
                )
                next_report = pos + FLASH_PROGRESS_STEP

    # DA expects END/START acks after the last chunk is consumed.
    cmd, res = da.get_command_result()
    if cmd != "CMD:END" or res != "OK":
        log(f"   [{label}] end mismatch: cmd={cmd!r} res={res!r}")
        return False
    da.ack()
    cmd2, res2 = da.get_command_result()
    if cmd2 != "CMD:START":
        log(f"   [{label}] after END mismatch: cmd={cmd2!r} res={res2!r}")
        return False
    return True


def write_flash_stream(da, entry, chunk_cap):
    fsize = entry.fsize
    upload_len = (fsize + 511) & ~511
    seg_max = max(FLASH_SEG_MAX, chunk_cap)
    nsegs = max(1, (upload_len + seg_max - 1) // seg_max)
    log(
        f">> WRITE-FLASH [{entry.name}] region={entry.region_xml} "
        f"offset={entry.offset:#x} file={entry.file_name} "
        f"fsize={fsize:#x} upload_len={upload_len:#x} segs={nsegs} seg_max={seg_max:#x}"
    )
    seg_off = 0
    idx = 0
    while seg_off < upload_len:
        seg_len = min(seg_max, upload_len - seg_off)
        idx += 1
        label = f"{entry.name} seg {idx}/{nsegs} @{seg_off:#x}"
        vlog(f"   [{label}] len={seg_len:#x} flash_off={entry.offset + seg_off:#x}")
        if not _write_flash_segment(da, entry, seg_off, seg_len, chunk_cap, label, upload_len):
            log(f"   [{entry.name}] segment FAILED at {seg_off:#x}")
            return False
        seg_off += seg_len
    log(f"   [{entry.name}] WRITE-FLASH OK")
    return True


def flash_entries(da, entries, chunk_cap, cache=None, state_dir=None,
                  force_vbmeta=False):
    """Validate and write all selected entries.  Fail closed at every step."""
    if not entries:
        log("flash: no entries selected")
        return False
    log(f"== flash plan ({len(entries)} partitions):")
    total = 0
    for e in entries:
        pad = (e.fsize + 511) & ~511
        total += pad
        log(format_entry_line(e))
    log(f"  total upload bytes: {total:#x} ({total / 1048576.0:.1f} MiB)")

    ok, problems = precheck_entries(entries, force_vbmeta=force_vbmeta)
    if not ok:
        for p in problems:
            log(f"  REFUSED: {p}")
        log("flash: static precheck failed; nothing was written")
        return False

    parts = get_pt_parts(da, cache=cache, state_dir=state_dir)
    log(f"== validating against DA partition table ({len(parts)} entries)")
    if not parts:
        log("flash: DA partition table is empty/unavailable; refusing to write")
        return False
    hw = get_hw_info(da, cache=cache, state_dir=state_dir)
    lu_sizes = hw_lu_sizes(hw)
    log(f"== UFS logical-unit sizes from HW-INFO: { {k: hex(v) for k, v in lu_sizes.items()} }")
    pt_by_lower = {name.lower(): (name, start, size) for name, start, size in parts}
    for e in entries:
        upload_len = (e.fsize + 511) & ~511
        if e.region_xml in lu_sizes:
            lu_size = lu_sizes[e.region_xml]
            if e.offset + upload_len > lu_size:
                log(
                    f"flash: {e.name}: region {e.region_xml} end "
                    f"{e.offset + upload_len:#x} > LU size {lu_size:#x}; refusing"
                )
                return False
            log(
                f"  LU ok: {e.region_xml} size={lu_size:#x} off={e.offset:#x} "
                f"upload={upload_len:#x}"
            )
        if e.region_xml not in PT_REGIONS:
            continue
        p = pt_by_lower.get(e.name.lower())
        if p is None:
            log(
                f"flash: partition {e.name!r} not found in DA partition table; "
                "refusing to write"
            )
            return False
        pname, pstart, psize = p
        if pstart != e.offset:
            log(
                f"flash: {e.name}: scatter offset {e.offset:#x} != DA start "
                f"{pstart:#x}; refusing to write"
            )
            return False
        if e.fsize > psize:
            log(
                f"flash: {e.name}: image {e.fsize:#x} > DA partition size "
                f"{psize:#x}; refusing to write"
            )
            return False
        if e.size > psize:
            log(
                f"flash: {e.name}: scatter size {e.size:#x} > DA size "
                f"{psize:#x} (using DA size for bound)"
            )
        log(
            f"  PT ok: {pname} start={pstart:#x} size={psize:#x} "
            f"(scatter off={e.offset:#x} size={e.size:#x})"
        )

    for e in entries:
        if not write_flash_stream(da, e, chunk_cap):
            log(f"flash: FAILED at partition {e.name}; stopping")
            return False
    log("== flash: all selected partitions written OK")
    return True


# ---------------------------------------------------------------------------
# READ-FLASH verify (same session)
# ---------------------------------------------------------------------------
def parse_verify_resume(spec):
    out = {}
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        name, sep, val = part.partition("=")
        if not sep:
            raise ValueError(f"bad verify-resume item {part!r} (want PART=OFFSET)")
        out[name.strip()] = int(val.strip(), 0)
    return out


def verify_entries(da, entries, resume=None, dumps_dir=None):
    """READ-FLASH read-back, streamed byte compare against the image file."""
    resume = resume or {}
    all_ok = True
    for e in entries:
        upload_len = (e.fsize + 511) & ~511
        read_len = (upload_len + VERIFY_ALIGN - 1) & ~(VERIFY_ALIGN - 1)
        off0 = 0
        if e.name in resume:
            off0 = int(resume[e.name])
            off0 -= off0 % VERIFY_SLICE
            if off0 < 0 or off0 >= read_len:
                off0 = 0
        log(
            f"== READ-FLASH verify [{e.name}] region={e.region_xml} "
            f"offset={e.offset:#x} upload_len={upload_len:#x} read_len={read_len:#x}"
            + (f" resume_at={off0:#x}" if off0 else "")
        )
        got_sz = os.path.getsize(e.file_path) if os.path.isfile(e.file_path) else -1
        if got_sz != e.fsize:
            log(f"VERIFY {e.name}: image size {got_sz:#x} != scatter fsize {e.fsize:#x}")
            all_ok = False
            continue
        keep = read_len <= VERIFY_SAVE_MAX and off0 == 0
        got = bytearray() if keep else None
        img_hash = hashlib.sha256()
        flash_hash = hashlib.sha256()
        bad = False
        match = True
        pad_zero = True
        off = off0
        t0 = time.monotonic()
        next_report = off + VERIFY_PROGRESS_STEP
        with open(e.file_path, "rb") as fh:
            fh.seek(off0)
            while off < read_len:
                n = min(VERIFY_SLICE, read_len - off)
                with mute():
                    data = da2_request(
                        da,
                        xml_read_flash(e.region_xml, e.offset + off, n),
                        f"READ-FLASH {e.name}@{off:#x}",
                    )
                if not data or len(data) != n:
                    log(
                        f"VERIFY {e.name}: slice off={off:#x} want={n:#x} "
                        f"got={0 if not data else len(data):#x} FAILED"
                    )
                    bad = True
                    break
                if got is not None:
                    got.extend(data)
                body_n = max(0, min(n, upload_len - off))
                if body_n:
                    flash_hash.update(data[:body_n])
                p = 0
                while p < body_n:
                    abs_off = off + p
                    if abs_off < e.fsize:
                        need = min(body_n - p, e.fsize - abs_off)
                        img_part = fh.read(need)
                        if len(img_part) != need:
                            bad = True
                            break
                        img_hash.update(img_part)
                        if data[p:p + need] != img_part:
                            match = False
                        p += need
                    else:
                        zlen = body_n - p
                        if any(data[p:p + zlen]):
                            pad_zero = False
                            match = False
                        p += zlen
                if bad:
                    break
                off += n
                if off >= next_report or off == read_len:
                    dt = max(time.monotonic() - t0, 1e-6)
                    log(
                        f"   verify {e.name}: {off:#x}/{read_len:#x} "
                        f"({off * 100.0 / read_len:.1f}%) "
                        f"{off / dt / 1048576.0:.2f} MiB/s"
                    )
                    next_report = off + VERIFY_PROGRESS_STEP
        if bad:
            all_ok = False
            continue
        if got is not None and dumps_dir:
            try:
                os.makedirs(dumps_dir, exist_ok=True)
                path = os.path.join(dumps_dir, f"readback_{e.name}.bin")
                with open(path, "wb") as wf:
                    wf.write(got)
                log(f"   saved {path} ({len(got):#x} bytes)")
            except OSError as exc:
                log(f"   could not save readback: {exc}")
        elif got is not None:
            log(f"   readback {len(got):#x} bytes (not saved: no dumps dir)")
        else:
            log(
                f"   readback not saved (read_len {read_len:#x} "
                f"> save cap {VERIFY_SAVE_MAX:#x})"
            )
        log(f"   image sha256 {img_hash.hexdigest()}")
        log(f"   flash sha256 {flash_hash.hexdigest()}")
        log(
            f"   match={match} pad_zero={pad_zero} "
            f"pad_len={upload_len - e.fsize:#x}"
        )
        if match:
            log(f"VERIFY {e.name}: OK" + (f" (partial from {off0:#x})" if off0 else ""))
        else:
            log(f"VERIFY {e.name}: MISMATCH")
            all_ok = False
    return all_ok


# ---------------------------------------------------------------------------
# READ-FLASH dump
# ---------------------------------------------------------------------------
def dump_region(da, region_xml, base_offset, length, out_path, slice_len=VERIFY_SLICE):
    """Dump ``length`` bytes at absolute offset ``base_offset`` via READ-FLASH.

    Writes atomically (``.part`` -> final path).  Returns a stats dict.
    """
    out_path = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp = out_path + ".part"
    h = hashlib.sha256()
    got = 0
    t0 = time.monotonic()
    step_log = 16 * 0x100000
    next_log = step_log
    try:
        with open(tmp, "wb") as fh:
            off = 0
            while off < length:
                n = min(slice_len, length - off)
                with mute():
                    data = da2_request(
                        da,
                        xml_read_flash(region_xml, base_offset + off, n),
                        f"READ-FLASH {region_xml}@{base_offset + off:#x}",
                    )
                if not data or len(data) != n:
                    raise IOError(
                        f"READ-FLASH short/failed at {off:#x} "
                        f"(got {0 if not data else len(data):#x}, want {n:#x})"
                    )
                fh.write(data)
                h.update(data)
                off += n
                got += len(data)
                if off >= next_log or off == length:
                    dt = max(time.monotonic() - t0, 1e-6)
                    log(
                        f"   dump {region_xml}@{base_offset:#x}: {off:#x}/{length:#x} "
                        f"({off * 100.0 / length:.1f}%) {off / dt / 1048576.0:.2f} MiB/s"
                    )
                    next_log += step_log
        os.replace(tmp, out_path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return {
        "path": out_path,
        "bytes": got,
        "sha256": h.hexdigest(),
        "region": region_xml,
        "offset": base_offset,
        "length": length,
    }
