# Local vendor assets

`kl8rescue` needs three vendor binaries at runtime. They are **not** included
in this repository because they are proprietary firmware artifacts:

| File | Size (bytes) | Required SHA-256 |
|---|---|---|
| `da1.bin` | 473,936 | `f659304114a4f73dc585128c8f7bb887cc7f60beefd7483434c21179e669bb06` |
| `da2.bin` | 405,820 | `5a13cd978dfea00ec8c6bd95ecbdad1c9bf734a1083dd6903bc1c0c50774164c` |
| `v5_auth` | 2,272 | `77f94383be2698f2a17a3ec4b4d16a28afc0666e56df646e4f7cc9d396566a32` |

The embedded stage 1 / stage 2 exploit shellcode lives in
`kl8rescue/constants.py` and is covered by the repository's MIT license.

## Where to get them

Use copies you are entitled to use: extract them from your own device's stock
firmware/recovery package or from a matching stock DA bundle. Do not use
random binaries from the internet; every command verifies the pinned SHA-256
and fails closed on a mismatch.

If a file has a different hash, it is probably a different DA build or auth
blob. Do not bypass the check for a KL8; follow `docs/PORTING.md` to re-derive
the constants and update `ASSET_SHA256` for that target instead.

## Option A: copy manually

Copy the three files into this directory:

```
kl8rescue/assets/da1.bin
kl8rescue/assets/da2.bin
kl8rescue/assets/v5_auth
```

## Option B: import through the CLI

From a clone or editable install:

```
python -m kl8rescue assets import \
  --da1  <path-to>/da1.bin \
  --da2  <path-to>/da2.bin \
  --auth <path-to>/v5_auth
python -m kl8rescue assets status
```

`import` hashes each source first and refuses mismatches. It copies atomically
into the asset directory and leaves existing files untouched if validation
fails.

## Out-of-tree asset directory

Set `KL8RESCUE_ASSETS_DIR` to keep vendor files outside the checkout (useful
for a non-editable install or a read-only site-packages directory):

```
# Windows PowerShell
$env:KL8RESCUE_ASSETS_DIR = "D:\kl8-assets"
python -m kl8rescue assets import --da1 ... --da2 ... --auth ...
```

```
# Linux / macOS
export KL8RESCUE_ASSETS_DIR="$HOME/.local/share/kl8rescue/assets"
python -m kl8rescue assets import --da1 ... --da2 ... --auth ...
```

`assets status`, `preflight`, `selftest`, and `unlock` all use the resolved
asset directory and report the exact path when a file is missing or wrong.

## Never commit

The repository `.gitignore` excludes these three filenames and `*.bin` by
default. Keep them, stock firmware images, dumps and auth blobs out of git
and out of issues/pull requests.
