"""Offline safety checks and log tools.

Three independent checks run before anything is written to the device:

* :func:`check_vbmeta` - AVB0 vbmeta self-hash and flags validation.  Stock
  KL8 vbmeta images have flags=0 and a valid hash; the recovery-experiment
  patched vbmeta (flags=3, verification + hashtree disabled) fails both the
  flags rule and the self-hash.  The flasher refuses such an image unless the
  operator explicitly forces it.

* :func:`check_preloader_wrapped` / :func:`check_preloader_raw` - the stock
  scatter references the raw preloader, but UFS boot needs the ``UFS_BOOT``
  wrapped container.  Only a validated wrapped image may be written.

* :func:`decode_expdb` - extract human-readable log clusters from an expdb
  partition dump (pstore/console/LK logs; see docs/RECOVERY_PLAYBOOK.md).
"""

import hashlib
import mmap
import os
import re
import struct

from .constants import (
    AVB_MAGIC,
    MMM_MAGIC,
    PRELOADER_UFS_HEADER_LEN,
    UFS_BOOT_MAGIC,
)

VBMETA_HEADER_SIZE = 256
AVB_ALG_NAMES = {
    1: "SHA256_RSA2048",
    2: "SHA256_RSA4096",
    3: "SHA256_RSA8192",
    4: "SHA512_RSA2048",
    5: "SHA512_RSA4096",
    6: "SHA512_RSA8192",
}
AVB_FLAG_HASHTREE_DISABLED = 1
AVB_FLAG_VERIFICATION_DISABLED = 2


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# AVB vbmeta
# ---------------------------------------------------------------------------
def _be(d, off, n):
    return int.from_bytes(d[off:off + n], "big")


def check_vbmeta_bytes(d, name=""):
    """Validate an AVB0 vbmeta blob.

    Returns a dict with ``ok`` (True only for a self-hash-valid blob with
    flags == 0), ``hash_ok``, ``stored_hash``, ``computed_hash`` and details.
    """
    out = {
        "name": name,
        "ok": False,
        "reason": "",
        "size": len(d),
        "magic": "",
        "version": None,
        "algorithm": 0,
        "algorithm_name": "",
        "flags": 0,
        "flags_names": [],
        "rollback_index": 0,
        "rollback_location": 0,
        "auth_size": 0,
        "aux_size": 0,
        "hash_ok": False,
        "stored_hash": "",
        "computed_hash": "",
        "sha256": hashlib.sha256(d).hexdigest(),
    }
    if len(d) < VBMETA_HEADER_SIZE:
        out["reason"] = f"file too small ({len(d)} bytes < {VBMETA_HEADER_SIZE})"
        return out
    if d[:4] != AVB_MAGIC:
        out["magic"] = d[:4].decode("latin1", errors="replace")
        out["reason"] = f"bad magic {d[:4]!r} (want AVB0)"
        return out
    out["magic"] = "AVB0"
    major = _be(d, 4, 4)
    minor = _be(d, 8, 4)
    out["version"] = f"{major}.{minor}"
    auth = _be(d, 12, 8)
    aux = _be(d, 20, 8)
    alg = _be(d, 28, 4)
    hash_off = _be(d, 32, 8)
    hash_sz = _be(d, 40, 8)
    sig_off = _be(d, 48, 8)
    sig_sz = _be(d, 56, 8)
    pk_off = _be(d, 64, 8)
    pk_sz = _be(d, 72, 8)
    rollback = _be(d, 112, 8)
    flags = _be(d, 120, 4)
    rollback_loc = _be(d, 124, 4)
    out.update(
        {
            "algorithm": alg,
            "algorithm_name": AVB_ALG_NAMES.get(alg, f"unknown({alg})"),
            "flags": flags,
            "rollback_index": rollback,
            "rollback_location": rollback_loc,
            "auth_size": auth,
            "aux_size": aux,
        }
    )
    names = []
    if flags & AVB_FLAG_HASHTREE_DISABLED:
        names.append("HASHTREE_DISABLED")
    if flags & AVB_FLAG_VERIFICATION_DISABLED:
        names.append("VERIFICATION_DISABLED")
    out["flags_names"] = names

    if major != 1:
        out["reason"] = f"unsupported required major version {major}"
        return out
    total = VBMETA_HEADER_SIZE + auth + aux
    if total > len(d):
        out["reason"] = f"auth+aux blocks ({total} bytes) exceed file size {len(d)}"
        return out
    if alg not in AVB_ALG_NAMES:
        out["reason"] = f"unsupported algorithm_type {alg}"
        return out
    if hash_sz == 0 or hash_off + hash_sz > auth:
        out["reason"] = f"hash block out of range (off={hash_off:#x} size={hash_sz:#x} auth={auth:#x})"
        return out

    digestmod = hashlib.sha512 if alg in (4, 5, 6) else hashlib.sha256
    h = digestmod()
    h.update(d[:VBMETA_HEADER_SIZE])
    h.update(d[VBMETA_HEADER_SIZE + auth:VBMETA_HEADER_SIZE + auth + aux])
    computed = h.digest()
    stored = d[VBMETA_HEADER_SIZE + hash_off:VBMETA_HEADER_SIZE + hash_off + hash_sz]
    out["computed_hash"] = computed.hex()
    out["stored_hash"] = stored.hex()
    out["hash_ok"] = computed == stored

    # AVB0 block layout: hash and signature offsets are relative to the start
    # of the authentication block; the public key offset is relative to the
    # start of the auxiliary block.  Stock images put the 256-byte signature
    # at 64..320 inside auth (exactly filling it) and the 192-byte public key
    # at 0..192 inside aux, so both ranges must be checked against their own
    # block.  A violation is a structural note, not a hash failure.
    out["sig_size"] = sig_sz
    out["pk_size"] = pk_sz
    problems = []
    if sig_off + sig_sz > auth:
        problems.append(
            f"signature range {sig_off:#x}+{sig_sz:#x} exceeds auth block {auth:#x}"
        )
    if pk_off + pk_sz > aux:
        problems.append(
            f"public-key range {pk_off:#x}+{pk_sz:#x} exceeds aux block {aux:#x}"
        )
    if problems:
        out["note"] = "; ".join(problems)

    if not out["hash_ok"]:
        out["reason"] = "self-hash mismatch (auth hash does not cover header+aux)"
        return out
    if flags != 0:
        out["reason"] = (
            "flags="
            + str(flags)
            + " ("
            + "|".join(names)
            + ") - not a stock flags=0 vbmeta"
        )
        return out
    out["ok"] = True
    out["reason"] = "valid AVB0, self-hash matches, flags=0"
    return out


def check_vbmeta(path):
    with open(path, "rb") as fh:
        d = fh.read()
    return check_vbmeta_bytes(d, name=os.path.basename(path))


def format_vbmeta_report(info):
    lines = [
        f"file: {info.get('name', '')}",
        f"size: {info['size']} bytes  sha256={info['sha256']}",
        f"magic: {info['magic'] or '?'}  version: {info['version']}",
        f"algorithm: {info['algorithm']} ({info['algorithm_name'] or '?'})",
        f"auth={info['auth_size']:#x} aux={info['aux_size']:#x} "
        f"rollback={info['rollback_index']} loc={info['rollback_location']}",
        f"flags: {info['flags']:#x} {'|'.join(info['flags_names'])}",
        f"hash ok: {info['hash_ok']}",
        f"  stored  : {info['stored_hash'] or '-'}",
        f"  computed: {info['computed_hash'] or '-'}",
        f"RESULT: {'PASS' if info['ok'] else 'FAIL'} - {info['reason']}",
    ]
    if info.get("note"):
        lines.insert(-1, f"note: {info['note']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Preloader container checks
# ---------------------------------------------------------------------------
def check_preloader_wrapped_bytes(d, name=""):
    """Validate a ``UFS_BOOT`` wrapped preloader container.

    Layout observed on the stock KL8 image (preloader_ufs.img, 401332 bytes):
      0x000  "UFS_BOOT"
      0x008  u32 0
      0x00c  u32 1
      0x010  u32 payload offset (0x1000)
      0x200  BRLYT table (180 bytes on the stock image)
      0x1000 raw preloader payload, starts "MMM\\x01"
    """
    out = {
        "name": name,
        "ok": False,
        "reason": "",
        "size": len(d),
        "magic": "",
        "header_version": None,
        "payload_offset": 0,
        "payload_size": 0,
        "payload_sha256": "",
        "brlyt": False,
        "payload_mmm": False,
        "sha256": hashlib.sha256(d).hexdigest() if d else "",
    }
    if len(d) < PRELOADER_UFS_HEADER_LEN:
        out["reason"] = f"file too small ({len(d)} bytes)"
        return out
    out["magic"] = d[:8].decode("latin1", errors="replace")
    if d[:8] != UFS_BOOT_MAGIC:
        out["reason"] = f"missing UFS_BOOT magic (got {d[:8]!r}) - raw preloader not allowed"
        return out
    f0, f1, poff = struct.unpack_from("<III", d, 8)
    out["header_version"] = (f0, f1)
    out["payload_offset"] = poff
    if f0 != 0 or f1 != 1:
        out["reason"] = f"unexpected header fields ({f0}, {f1})"
        return out
    if poff < PRELOADER_UFS_HEADER_LEN or poff >= len(d):
        out["reason"] = f"bad payload offset {poff:#x} (file size {len(d):#x})"
        return out
    out["brlyt"] = d.find(b"BRLYT", 0, PRELOADER_UFS_HEADER_LEN) >= 0
    payload = d[poff:]
    out["payload_size"] = len(payload)
    out["payload_sha256"] = hashlib.sha256(payload).hexdigest()
    out["payload_mmm"] = payload[:4] == MMM_MAGIC
    if not out["payload_mmm"]:
        out["reason"] = f"payload does not start with MMM\\x01 (got {payload[:4]!r})"
        return out
    out["ok"] = True
    out["reason"] = "valid UFS_BOOT wrapper, payload at 0x%x, MMM\\x01 payload" % poff
    return out


def check_preloader_wrapped(path):
    with open(path, "rb") as fh:
        d = fh.read()
    return check_preloader_wrapped_bytes(d, name=os.path.basename(path))


def check_preloader_raw(path):
    """Validate a raw MTK preloader payload (starts with MMM\\x01)."""
    out = {
        "name": os.path.basename(path),
        "ok": False,
        "reason": "",
        "size": os.path.getsize(path),
        "sha256": "",
        "wrapped": False,
    }
    with open(path, "rb") as fh:
        head = fh.read(16)
    out["sha256"] = _sha256_file(path)
    if head[:8] == UFS_BOOT_MAGIC:
        out["wrapped"] = True
        out["reason"] = "this is a UFS_BOOT wrapped image, not a raw payload"
        return out
    if head[:4] != MMM_MAGIC:
        out["reason"] = f"does not start with MMM\\x01 (got {head[:4]!r})"
        return out
    if out["size"] < 4096:
        out["reason"] = f"implausibly small raw preloader ({out['size']} bytes)"
        return out
    out["ok"] = True
    out["reason"] = "raw MTK preloader payload (MMM\\x01)"
    return out


def format_preloader_report(info):
    lines = [
        f"file: {info.get('name', '')}",
        f"size: {info['size']} bytes  sha256={info['sha256']}",
        f"magic: {info.get('magic', '') or '?'}",
    ]
    if "payload_offset" in info:
        lines += [
            f"payload_offset: {info['payload_offset']:#x}  payload_size: {info['payload_size']:#x}",
            f"BRLYT table: {info['brlyt']}  payload MMM magic: {info['payload_mmm']}",
            f"payload sha256: {info['payload_sha256'] or '-'}",
        ]
    lines.append(f"RESULT: {'PASS' if info['ok'] else 'FAIL'} - {info['reason']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# expdb dump decoder
# ---------------------------------------------------------------------------
_EXPDB_RE = re.compile(rb"[\x20-\x7e\r\n\t]{10,}")
EXPDB_MARKERS = (
    "panic",
    "watchdog",
    "wdt",
    "avb",
    "vbmeta",
    "verity",
    "kedump",
    "lk",
    "boot",
    "expdb",
    "ufs",
    "emmc",
    "dram",
    "sla",
    "drm",
)


def scan_expdb(path, min_run=10, max_run=1 << 20):
    """Return ``[(offset, bytes), ...]`` printable runs from ``path``."""
    runs = []
    size = os.path.getsize(path)
    if size == 0:
        return runs
    pattern = re.compile(rb"[\x20-\x7e\r\n\t]{%d,}" % min_run)
    with open(path, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            for m in pattern.finditer(mm):
                data = m.group(0)
                start = m.start()
                while len(data) > max_run:
                    runs.append((start, data[:max_run]))
                    start += max_run
                    data = data[max_run:]
                runs.append((start, data))
        finally:
            mm.close()
    return runs


def decode_expdb(path, out_path=None, min_run=10, cluster_gap=0x2000,
                 cluster_max=0x20000, markers=True):
    """Cluster printable text from an expdb dump into a readable report.

    Text runs separated by less than ``cluster_gap`` bytes are merged into a
    cluster (capped at ``cluster_max`` bytes) and written with their offsets.
    Returns a stats dict; if ``out_path`` is given a text report is saved.
    """
    runs = scan_expdb(path, min_run=min_run)
    clusters = []
    cur = []
    for off, data in runs:
        if cur:
            prev_off, prev_data = cur[-1]
            gap = off - (prev_off + len(prev_data))
            csize = sum(len(d) for _, d in cur)
            if gap > cluster_gap or csize + len(data) > cluster_max:
                clusters.append(cur)
                cur = []
        cur.append((off, data))
    if cur:
        clusters.append(cur)

    stats = {
        "path": path,
        "out_path": out_path,
        "size": os.path.getsize(path),
        "runs": len(runs),
        "clusters": len(clusters),
        "text_bytes": sum(len(d) for _, d in runs),
        "markers": {},
    }

    out_lines = []
    for idx, cluster in enumerate(clusters):
        start = cluster[0][0]
        end = cluster[-1][0] + len(cluster[-1][1])
        text = b"".join(d for _, d in cluster).decode("utf-8", errors="replace")
        lines = text.splitlines()
        out_lines.append(
            f"########## cluster {idx} @ {start:#x}..{end:#x} n={len(lines)} ##########"
        )
        out_lines.extend(lines)
        out_lines.append("")
    body = "\n".join(out_lines)

    if markers:
        low = body.lower()
        stats["markers"] = {m: low.count(m) for m in EXPDB_MARKERS if low.count(m)}

    if out_path:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        header = (
            f"expdb decode: {path}\n"
            f"size={stats['size']} runs={stats['runs']} clusters={stats['clusters']} "
            f"text_bytes={stats['text_bytes']}\n"
            f"markers: {stats['markers']}\n\n"
        )
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(header)
            fh.write(body)
    return stats
