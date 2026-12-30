"""Local vendor asset handling for da1.bin, da2.bin and v5_auth.

The three binaries are vendor firmware artifacts and are not distributed with
the source repository.  Users import copies from their own stock firmware or
matching recovery package; every path still verifies the pinned hashes in
``constants.ASSET_SHA256`` before use.
"""

import hashlib
import os
import shutil
import tempfile

from .constants import (
    ASSET_SHA256,
    ASSETS_DIR,
    AUTH_FILE,
    DA1_FILE,
    DA2_FILE,
)

ASSET_NAMES = ("da1.bin", "da2.bin", "v5_auth")
_DEFAULT_PATHS = {
    "da1.bin": DA1_FILE,
    "da2.bin": DA2_FILE,
    "v5_auth": AUTH_FILE,
}


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def asset_path(name, dest_dir=None):
    if dest_dir:
        return os.path.join(os.path.abspath(dest_dir), name)
    return _DEFAULT_PATHS[name]


def asset_status(dest_dir=None, check_hashes=True):
    """Return one status dict per asset: path, presence, size, hashes, ok."""
    rows = []
    for name in ASSET_NAMES:
        path = asset_path(name, dest_dir)
        present = os.path.isfile(path)
        actual = ""
        size = 0
        if present:
            size = os.path.getsize(path)
            if check_hashes:
                actual = file_sha256(path)
        want = ASSET_SHA256.get(name, "")
        rows.append({
            "name": name,
            "path": path,
            "present": present,
            "size": size,
            "actual": actual,
            "want": want,
            "ok": present and (not check_hashes or actual == want),
        })
    return rows


def verify_assets(dest_dir=None, check_hashes=True):
    """Return human-readable problems for missing or mismatched assets."""
    problems = []
    for row in asset_status(dest_dir=dest_dir, check_hashes=check_hashes):
        if not row["present"]:
            problems.append(
                f"missing asset {row['name']}: {row['path']} "
                "(see kl8rescue/assets/README.md)"
            )
        elif row["want"] and row["actual"] != row["want"]:
            problems.append(
                f"asset {row['name']} hash mismatch: {row['actual']} != {row['want']}"
            )
    return problems


def import_assets(sources, dest_dir=None):
    """Verify user-supplied files then copy them into the asset directory.

    ``sources`` maps asset name (``da1.bin``, ``da2.bin``, ``v5_auth``) to an
    existing local path.  All files are checked before any copy starts.
    Returns ``(copied_names, errors)``.
    """
    errors = []
    checked = []
    if not sources:
        return [], ["no asset files given"]
    for name in ASSET_NAMES:
        if name not in sources:
            continue
        src = os.path.abspath(os.path.expanduser(sources[name]))
        if not os.path.isfile(src):
            errors.append(f"{name}: source file not found: {src}")
            continue
        digest = file_sha256(src)
        want = ASSET_SHA256.get(name, "")
        if want and digest != want:
            errors.append(f"{name}: hash mismatch for {src}: {digest} != {want}")
            continue
        checked.append((name, src, digest))
    if errors:
        return [], errors

    copied = []
    dest_root = os.path.abspath(dest_dir) if dest_dir else ASSETS_DIR
    os.makedirs(dest_root, exist_ok=True)
    for name, src, digest in checked:
        dest = os.path.join(dest_root, name)
        fd, tmp = tempfile.mkstemp(prefix="." + name + ".", suffix=".part", dir=dest_root)
        try:
            with os.fdopen(fd, "wb") as out_fh, open(src, "rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh, length=1 << 20)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            got = file_sha256(tmp)
            if got != digest:
                raise OSError(f"copy verification failed: {got} != {digest}")
            os.replace(tmp, dest)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        copied.append(name)
    return copied, []
