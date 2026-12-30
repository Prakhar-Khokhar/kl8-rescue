"""Scatter parsing, partition selection and image preparation for flashing.

``MT6835_Android_scatter.txt`` lists every partition with its region, linear
start address, size and image file.  This module turns that into
:class:`ScatterEntry` records and handles the two KL8-specific safety rules:

1. **Preloader** - the scatter references the *raw* preloader.  Writing raw
   preloader bytes to UFS-LUA0/LUA1 bricks boot; the stock wrapped container
   (``UFS_BOOT`` magic, payload at 0x1000) must be written instead.  The tool
   refuses to flash ``preloader`` / ``preloader_backup`` unless a validated
   wrapped image from the firmware directory is substituted.

2. **Sparse images** - ``super`` / ``tranfs`` / ``userdata`` are Android
   sparse.  The stock DA2 raw-write path rejects them, so any downloadable
   sparse image is expanded to ``work/raw/<name>.raw`` (cached with metadata)
   and the expanded raw file is what gets uploaded.  The expanded size must
   fit inside the scatter partition.

3. **Never-write partitions** - ``efuse`` and ``seccfg`` are excluded from
   every selection path (preset expansion, explicit names, single-file
   flash) and from :func:`validate_flash_entry`.
"""

import os
import struct
from dataclasses import dataclass, field

from .constants import (
    NEVER_WRITE_PARTITIONS,
    PRELOADER_PARTITIONS,
    PRELOADER_WRAP_CANDIDATES,
    REGION_XML,
    SPARSE_MAGIC,
)
from .logger import log
from .unsparse import is_sparse_image, load_meta, sparse_expanded_size, unsparse

SCATTER_TOKEN_ALL = "all"
SCATTER_TOKEN_EXCEPT_PREFIX = "@all-downloadable-except="


@dataclass
class ScatterEntry:
    index: int
    name: str
    region: str
    region_xml: str
    storage_kind: str
    offset: int
    size: int
    file_name: str
    file_path: str
    fsize: int
    is_download: bool
    is_upgradable: bool
    storage: str
    part_type: str
    operation: str
    orig_file_name: str = field(default="")
    orig_file_path: str = field(default="")
    expanded_from_sparse: bool = False
    preloader_override: bool = False

    def __post_init__(self):
        if not self.orig_file_name:
            self.orig_file_name = self.file_name
        if not self.orig_file_path:
            self.orig_file_path = self.file_path


def parse_scatter(scatter_path):
    """Parse an MTK scatter text file into a list of :class:`ScatterEntry`."""
    root = os.path.dirname(os.path.abspath(scatter_path))
    with open(scatter_path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    entries = []
    blocks = text.split("- partition_index:")[1:]
    for block in blocks:
        d = {}
        for line in block.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("-"):
                continue
            if ":" not in s:
                continue
            k, v = s.split(":", 1)
            d[k.strip()] = v.strip()
        if "partition_name" not in d:
            continue
        region = d.get("region", "")
        if region not in REGION_XML:
            continue
        file_name = d.get("file_name", "")
        file_path = os.path.join(root, file_name) if file_name and file_name.upper() != "NONE" else ""
        fsize = os.path.getsize(file_path) if file_path and os.path.isfile(file_path) else -1
        entries.append(
            ScatterEntry(
                index=len(entries),
                name=d.get("partition_name", ""),
                region=region,
                region_xml=REGION_XML[region],
                storage_kind="ufs" if region.startswith("UFS_") else "emmc",
                offset=int(d.get("linear_start_addr", "0"), 0),
                size=int(d.get("partition_size", "0"), 0),
                file_name=file_name,
                file_path=file_path,
                fsize=fsize,
                is_download=d.get("is_download", "").lower() == "true",
                is_upgradable=d.get("is_upgradable", "").lower() == "true",
                storage=d.get("storage", ""),
                part_type=d.get("type", ""),
                operation=d.get("operation_type", ""),
            )
        )
    return entries


def filter_storage(entries, kind):
    return [e for e in entries if e.storage_kind == kind]


def download_entries(entries):
    out = []
    for e in entries:
        if e.name.lower() in NEVER_WRITE_PARTITIONS:
            continue
        if e.is_download and e.file_name and e.file_name.upper() != "NONE":
            out.append(e)
    return out


def _split_tokens(specs):
    tokens = []
    for s in specs or []:
        for t in str(s).split(","):
            t = t.strip()
            if t:
                tokens.append(t)
    return tokens


def select_entries(entries, specs=None):
    """Select entries by name list (comma separated, repeated, or ``all``).

    Supported tokens:
      ``all``                          every downloadable entry
      ``@all-downloadable-except=a,b`` every downloadable entry except a, b
      ``<partition_name>``             one downloadable entry (case-insensitive)
    Result keeps scatter order and has no duplicates.
    """
    candidates = download_entries(entries)
    tokens = _split_tokens(specs)
    if not tokens:
        return candidates
    by_name = {e.name: e for e in entries}
    by_lower = {k.lower(): v for k, v in by_name.items()}
    chosen = []
    for tok in tokens:
        low = tok.lower()
        if low == SCATTER_TOKEN_ALL:
            chosen.extend(candidates)
            continue
        if low.startswith(SCATTER_TOKEN_EXCEPT_PREFIX):
            skip = {
                x.strip().lower()
                for x in tok[len(SCATTER_TOKEN_EXCEPT_PREFIX):].split(",")
                if x.strip()
            }
            chosen.extend(e for e in candidates if e.name.lower() not in skip)
            continue
        e = by_name.get(tok) or by_lower.get(low)
        if e is None:
            raise ValueError(f"unknown partition in scatter: {tok!r}")
        if low in NEVER_WRITE_PARTITIONS:
            raise ValueError(f"partition {tok!r} is never written by kl8rescue")
        if not e.is_download or not e.file_name or e.file_name.upper() == "NONE":
            raise ValueError(f"partition {tok!r} is not a downloadable scatter image")
        chosen.append(e)
    uniq = {e.index: e for e in chosen}
    return [e for e in entries if e.index in uniq]


def validate_flash_entry(e):
    """Static checks on a single entry before any bytes go to the device."""
    if e.name.lower() in NEVER_WRITE_PARTITIONS:
        raise ValueError(f"{e.name}: partition is excluded from all writes")
    if not e.is_download:
        raise ValueError(f"{e.name}: scatter is_download=false")
    if not e.file_name or e.file_name.upper() == "NONE":
        raise ValueError(f"{e.name}: scatter has no image file")
    if not e.file_path or not os.path.isfile(e.file_path):
        raise ValueError(f"{e.name}: image missing: {e.file_path}")
    if e.fsize <= 0:
        raise ValueError(f"{e.name}: empty image: {e.file_path}")
    if e.size <= 0:
        raise ValueError(f"{e.name}: bad partition size {e.size:#x}")
    if e.fsize > e.size:
        raise ValueError(f"{e.name}: image {e.fsize:#x} exceeds partition {e.size:#x}")
    if 0xFFFF0000 <= e.offset < 0x100000000:
        raise ValueError(f"{e.name}: reserved offset {e.offset:#x}")


def format_entry_line(e):
    pad = (e.fsize + 511) & ~511
    return (
        f"  {e.index:3d} {e.name:22s} {e.region_xml:11s} off={e.offset:#012x} "
        f"size={e.size:#012x} file={e.file_name} fsize={e.fsize:#x} upload={pad:#x}"
    )


# ---------------------------------------------------------------------------
# Safety rule 1: wrapped preloader substitution
# ---------------------------------------------------------------------------
def find_wrapped_preloader(firmware_dir):
    """Return the first wrapped preloader candidate that passes validation."""
    from .checks import check_preloader_wrapped

    for name in PRELOADER_WRAP_CANDIDATES:
        path = os.path.join(firmware_dir, name)
        if os.path.isfile(path):
            info = check_preloader_wrapped(path)
            if info["ok"]:
                return path, info
    return None, None


def apply_preloader_override(entry, firmware_dir):
    """Swap a raw preloader entry for the validated wrapped stock image."""
    if entry.name not in PRELOADER_PARTITIONS:
        return entry
    path, info = find_wrapped_preloader(firmware_dir)
    if not path:
        raise ValueError(
            f"{entry.name}: no valid wrapped preloader "
            f"({', '.join(PRELOADER_WRAP_CANDIDATES)}) in {firmware_dir}; "
            "refusing to write the raw preloader image"
        )
    fsize = os.path.getsize(path)
    if fsize > entry.size:
        raise ValueError(
            f"{entry.name}: wrapped preloader {fsize:#x} > partition {entry.size:#x}"
        )
    log(
        f"  preloader override {entry.name}: {entry.orig_file_name} -> "
        f"{os.path.basename(path)} (wrapped {fsize:#x}, payload {info['payload_size']:#x})"
    )
    entry.file_path = path
    entry.file_name = os.path.basename(path)
    entry.fsize = fsize
    entry.preloader_override = True
    return entry


# ---------------------------------------------------------------------------
# Safety rule 2: sparse -> raw expansion cache
# ---------------------------------------------------------------------------
def plan_raw_cache_path(raw_dir, entry):
    return os.path.join(raw_dir, f"{entry.name}.raw")


def cache_is_valid(cache_path, src_path, expanded):
    if not os.path.isfile(cache_path):
        return False
    try:
        if os.path.getsize(cache_path) != expanded:
            return False
        st = os.stat(src_path)
    except OSError:
        return False
    meta = load_meta(cache_path)
    if not meta:
        return False
    return (
        os.path.abspath(meta.get("src", "")) == os.path.abspath(src_path)
        and meta.get("src_size") == st.st_size
        and meta.get("src_mtime_ns") == st.st_mtime_ns
        and meta.get("raw_size") == expanded
    )


def prepare_sparse_entry(entry, raw_dir, progress=None):
    """Expand a sparse scatter image into the raw cache and repoint the entry."""
    if entry.expanded_from_sparse:
        return entry
    if not entry.file_path or not os.path.isfile(entry.file_path):
        return entry
    if not is_sparse_image(entry.file_path):
        return entry
    expanded = sparse_expanded_size(entry.file_path)
    if expanded is None:
        raise ValueError(f"{entry.name}: unreadable sparse header in {entry.file_path}")
    if expanded <= 0:
        raise ValueError(f"{entry.name}: sparse image expands to 0 bytes")
    if expanded > entry.size:
        raise ValueError(
            f"{entry.name}: expanded size {expanded:#x} exceeds partition {entry.size:#x}"
        )
    cache = plan_raw_cache_path(raw_dir, entry)
    src = os.path.abspath(entry.file_path)
    if cache_is_valid(cache, src, expanded):
        log(f"  sparse cache hit {entry.name}: {os.path.basename(cache)} ({expanded:#x})")
    else:
        log(f"  sparse -> raw {entry.name}: {os.path.basename(src)} -> {cache}")
        unsparse(src, cache, progress=progress)
    orig_name = entry.orig_file_name or entry.file_name
    entry.file_path = cache
    entry.file_name = f"{os.path.basename(cache)} (raw of {orig_name})"
    entry.fsize = expanded
    entry.expanded_from_sparse = True
    return entry


def expand_sparse_entries(entries, raw_dir, progress=None):
    """Apply :func:`prepare_sparse_entry` to every sparse entry in the list."""
    for e in entries:
        prepare_sparse_entry(e, raw_dir, progress=progress)
    return entries


def sparse_cache_bytes_needed(entries, raw_dir):
    """Disk bytes needed under ``raw_dir`` for sparse images not cached yet."""
    need = 0
    for e in entries:
        if e.expanded_from_sparse or not e.file_path or not os.path.isfile(e.file_path):
            continue
        if not is_sparse_image(e.file_path):
            continue
        expanded = sparse_expanded_size(e.file_path)
        if not expanded:
            continue
        cache = plan_raw_cache_path(raw_dir, e)
        if not cache_is_valid(cache, os.path.abspath(e.file_path), expanded):
            need += expanded
    return need


def entry_upload_len(entry):
    return (entry.fsize + 511) & ~511


def planes_summary(entries):
    total = sum(entry_upload_len(e) for e in entries)
    return total
