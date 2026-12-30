# Contributing to KL8 Rescue

Thanks for helping improve the recovery tooling. This project is small and
hardware-adjacent: the best contributions are careful, testable and keep the
fail-closed safety gates intact.

## Ground rules

1. **Never commit vendor binaries or firmware.** `da1.bin`, `da2.bin`,
   `v5_auth`, stock firmware packages, boot/recovery images, dumps and auth
   blobs stay local. See [kl8rescue/assets/README.md](kl8rescue/assets/README.md).
2. **Never weaken a safety gate.** `efuse` and `seccfg` must stay excluded from
   every write path; raw preloaders, invalid wrappers and failing vbmeta images
   must stay refused; bounds/partition-table checks stay fail-closed.
3. **Use synthetic fixtures in tests.** Generate small images in code or
   `tempfile.TemporaryDirectory()`; do not add real device data.
4. **Scrub personal data.** No local paths, usernames, IMEI/serial numbers,
   account handles, device dumps or log files in commits, issues or PRs.
5. **Keep the dependency surface small.** Runtime is stdlib + `pyserial`.
   `unicorn` and `capstone` belong to the optional `dev` extra. Open an issue
   before adding a new dependency.
6. **Stay in scope.** This is a KL8/MT6835 recovery tool. Ports for other
   MT6835 builds are welcome when documented and proven in `tests/sim/`; see
   [docs/PORTING.md](docs/PORTING.md).

## Development setup

Use Python 3.10+; CI tests 3.10 and 3.12 on Windows and Linux.

```console
git clone https://github.com/Prakhar-Khokhar/kl8-rescue.git
cd kl8-rescue
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

The editable install plus `dev` extras gives you `pyserial`, `unicorn` and
`capstone`. If you only need the tool, `python -m pip install -e .` is enough.

## Running checks

Run these before opening a pull request:

```console
python -m compileall -q kl8rescue tests
python -m unittest discover -s tests -v
python -m kl8rescue --work-dir .ci-work selftest
python -m kl8rescue --help
```

What runs without local assets or firmware:

- all synthetic unit tests;
- embedded shellcode invariant checks;
- CLI parsing, config and sparse/AVB/preloader helpers;
- `selftest` with the local-asset check skipped.

What runs only when you provide local files:

- `KL8_TEST_FIRMWARE=<dir>` enables stock hash, preflight and dry-run tests;
- `KL8_TEST_PATCHED_VBMETA=<path>` enables the known-bad flags=3 vbmeta check;
- placing `da1.bin`, `da2.bin`, `v5_auth` in `kl8rescue/assets/` (or pointing
  `KL8RESCUE_ASSETS_DIR` at them) enables the asset hash test and full
  `preflight`.

Optional Unicorn proof harnesses (require `unicorn` and a local `da2.bin`):

```console
cd tests/sim
python kl8_da2_exploit_sim.py stub
python kl8_da2_full_sim.py stage
```

For a real-device bug, do **not** paste raw logs without checking them for
local paths or identifiers. Redact paths, serial numbers and IMEI first. The
maintainer cannot debug every phone state remotely, so include:

- tool version (`python -m kl8rescue --version`);
- exact command and flags;
- firmware package identifier;
- the last 20-40 relevant log lines with local paths removed;
- whether `preflight`, `assets status` and `selftest` passed.

## Coding style

- Follow the existing module layout: `cli.py`/`tui.py` stay thin; shared
  operations live in `ops.py`; device I/O stays in `session.py`, `brom.py`,
  `da.py`, `exploit.py`, `flash.py`.
- Keep output ASCII-only for Windows terminals. Use the existing logger
  (`log`, `vlog`) instead of `print`.
- Prefer pure helpers at the edges and explicit return dicts/booleans in
  `ops.py`.
- Keep CLI exit codes: `0` pass, `1` fail/refusal, `2` usage error, `130`
  interrupted.
- Add a comment only when the reason cannot be expressed in code.
- Update docs in the same PR when behavior, CLI flags or safety rules change.

## Pull request process

1. Open a focused branch from `main`.
2. Keep commits small and messages in the imperative mood, e.g.
   `checks: reject truncated sparse headers`.
3. Add or update tests in `tests/test_offline.py` (synthetic only).
4. Update `README.md`, `docs/USAGE.md` and `CHANGELOG.md` if user-facing
   behavior changed.
5. Confirm the checks above pass and that `git status` shows no vendor
   binaries, firmware, dumps or runtime `work/` files.
6. Describe what changed, why, and what hardware (if any) you tested on. Do
   not include device serials or IMEI.

## Reporting security or safety-gate issues

If you find a way to bypass the `efuse`/`seccfg` exclusion, wrapped-preloader
gate, vbmeta gate, partition-table/bounds refusal or asset hash check, please
follow [SECURITY.md](SECURITY.md) instead of opening a public issue with
exploit details.

## License

By contributing, you agree that your contributions are licensed under the
project's [MIT License](LICENSE). You confirm you have the right to submit
the code and documentation and that no proprietary vendor binaries or
third-party confidential material are included.
