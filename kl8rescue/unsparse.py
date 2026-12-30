"""Android sparse image (v1) -> raw partition image converter.

Stock KL8 scatter images for ``super``, ``tranfs`` and ``userdata`` are
Android sparse images.  The stock DA2 raw-write path runs a space check on
the sparse container and rejects them, so those images are expanded to raw
files once and cached under ``work/raw/<name>.raw`` (see ``scatter.py``).

Format (all little-endian):
  header 28 bytes: magic 0xED26FF3A, major(2) minor(2), file_hdr_sz(2),
                   chunk_hdr_sz(2), blk_sz(4), total_blks(4), total_chunks(4),
                   checksum(4)
  chunk header 12 bytes: type(2), reserved(2), chunk_sz(4), total_sz(4)
    CAC1 RAW       chunk_sz*blk bytes of data follow
    CAC2 FILL      4-byte pattern repeated chunk_sz*blk times
    CAC3 DONT_CARE chunk_sz*blk zero bytes
    CAC4 CRC32     total_sz-12 bytes of checksum payload (skipped)
"""

import hashlib
import json
import os
import struct
import time

from .constants import SPARSE_MAGIC
from .logger import log

CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4

_COPY_BUF = 1 << 22  # 4 MiB streaming copy buffer


def parse_header(fh):
    hdr = fh.read(28)
    if len(hdr) < 28:
        raise ValueError("short sparse header")
    (magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, checksum) = struct.unpack(
        "<IHHHHIIII", hdr
    )
    if magic != SPARSE_MAGIC:
        raise ValueError(f"not a sparse image: magic={magic:#x}")
    if major != 1:
        raise ValueError(f"unsupported sparse major {major}")
    if file_hdr_sz < 28 or chunk_hdr_sz < 12 or blk_sz == 0:
        raise ValueError("bad sparse header sizes")
    return {
        "magic": magic,
        "major": major,
        "minor": minor,
        "file_hdr_sz": file_hdr_sz,
        "chunk_hdr_sz": chunk_hdr_sz,
        "blk_sz": blk_sz,
        "total_blks": total_blks,
        "total_chunks": total_chunks,
        "checksum": checksum,
    }


def sparse_header_info(path):
    """Return the parsed 28-byte header if ``path`` is sparse v1, else None."""
    try:
        with open(path, "rb") as fh:
            return parse_header(fh)
    except (OSError, ValueError):
        return None


def is_sparse_image(path):
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return len(magic) == 4 and struct.unpack("<I", magic)[0] == SPARSE_MAGIC
    except OSError:
        return False


def sparse_expanded_size(path):
    info = sparse_header_info(path)
    if info is None:
        return None
    return info["blk_sz"] * info["total_blks"]


def load_meta(raw_path):
    """Load the sidecar ``<raw>.json`` written by :func:`unsparse`."""
    try:
        with open(raw_path + ".json", "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_meta(raw_path, meta):
    tmp = raw_path + ".json.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    os.replace(tmp, raw_path + ".json")


def _emit(progress, done, total, chunks, total_chunks):
    if progress is not None:
        try:
            progress(done, total, chunks, total_chunks)
        except Exception:
            pass


def unsparse(src, dst, progress=None, do_hash=False, verify_src=True):
    """Expand sparse ``src`` to raw ``dst`` atomically.

    Returns the metadata dict that is also written to ``dst + ".json"``.
    Raises ``ValueError`` on any structural mismatch (truncated chunk, wrong
    block count, wrong expanded size); a partial ``.part`` file is removed.
    """
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".part"
    src_stat = os.stat(src)
    src_sha = None
    if do_hash:
        h = hashlib.sha256()
        with open(src, "rb") as sf:
            while True:
                b = sf.read(_COPY_BUF)
                if not b:
                    break
                h.update(b)
        src_sha = h.hexdigest()

    try:
        with open(src, "rb") as f:
            hdr = parse_header(f)
            blk = hdr["blk_sz"]
            expanded = blk * hdr["total_blks"]
            f.seek(hdr["file_hdr_sz"])
            log(
                f"unsparse: {os.path.basename(src)} blk={blk:#x} "
                f"blocks={hdr['total_blks']} chunks={hdr['total_chunks']} "
                f"expanded={expanded:#x}"
            )
            zero = b"\x00" * (1 << 20)
            written = 0
            blocks = 0
            chunks = 0
            t0 = time.monotonic()
            raw_hash = hashlib.sha256() if do_hash else None
            last_pct = -1

            with open(tmp, "wb") as out:
                while chunks < hdr["total_chunks"]:
                    ch = f.read(12)
                    if len(ch) < 12:
                        raise ValueError(f"truncated chunk header at chunk {chunks}")
                    ctype, _res, csz, tsz = struct.unpack("<HHII", ch)
                    chunks += 1
                    data_sz = max(0, tsz - 12)
                    if ctype == CHUNK_RAW:
                        want = csz * blk
                        if data_sz != want:
                            raise ValueError(
                                f"RAW chunk {chunks}: total_sz {tsz:#x} != {want:#x}+12"
                            )
                        left = want
                        while left > 0:
                            b = f.read(min(left, _COPY_BUF))
                            if not b:
                                raise ValueError("truncated RAW chunk")
                            out.write(b)
                            if raw_hash:
                                raw_hash.update(b)
                            left -= len(b)
                        written += want
                        blocks += csz
                    elif ctype == CHUNK_FILL:
                        fill = f.read(4)
                        if len(fill) < 4:
                            raise ValueError("truncated FILL value")
                        want = csz * blk
                        pat = fill * ((1 << 20) // 4)
                        left = want
                        while left > 0:
                            n = min(left, len(pat))
                            out.write(pat[:n])
                            if raw_hash:
                                raw_hash.update(pat[:n])
                            left -= n
                        written += want
                        blocks += csz
                    elif ctype == CHUNK_DONT_CARE:
                        want = csz * blk
                        left = want
                        while left > 0:
                            n = min(left, len(zero))
                            out.write(zero[:n])
                            if raw_hash:
                                raw_hash.update(zero[:n])
                            left -= n
                        written += want
                        blocks += csz
                    elif ctype == CHUNK_CRC32:
                        if data_sz:
                            f.seek(data_sz, os.SEEK_CUR)
                    else:
                        raise ValueError(f"unknown chunk type {ctype:#x}")
                    if expanded:
                        pct = int(written * 100 / expanded)
                        if pct != last_pct:
                            last_pct = pct
                            _emit(progress, written, expanded, chunks, hdr["total_chunks"])
                if blocks != hdr["total_blks"]:
                    raise ValueError(
                        f"block count {blocks:#x} != header {hdr['total_blks']:#x}"
                    )
                if written != expanded:
                    raise ValueError(
                        f"written {written:#x} != expanded {expanded:#x}"
                    )
            dt = max(time.monotonic() - t0, 1e-6)
            log(
                f"unsparse: wrote {written:#x} bytes in {dt:.1f}s "
                f"({written / dt / 1048576.0:.1f} MiB/s)"
            )
        if verify_src and do_hash:
            with open(src, "rb") as sf:
                h2 = hashlib.sha256()
                while True:
                    b = sf.read(_COPY_BUF)
                    if not b:
                        break
                    h2.update(b)
            if h2.hexdigest() != src_sha:
                raise ValueError("source image changed during conversion")
        os.replace(tmp, dst)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

    meta = {
        "src": src,
        "dst": dst,
        "src_size": src_stat.st_size,
        "src_mtime_ns": src_stat.st_mtime_ns,
        "src_sha256": src_sha,
        "raw_size": expanded,
        "raw_sha256": raw_hash.hexdigest() if raw_hash else None,
        "blk_sz": blk,
        "total_blks": hdr["total_blks"],
        "chunks": hdr["total_chunks"],
    }
    save_meta(dst, meta)
    return meta
