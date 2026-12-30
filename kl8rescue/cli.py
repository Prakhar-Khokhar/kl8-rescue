"""Command-line interface for kl8rescue.

Run ``python -m kl8rescue`` with no arguments for the interactive TUI, or
pick a subcommand (``--help`` lists everything).  Global options go before
the subcommand: ``--work-dir``, ``--firmware``, ``--port``, ``--verbose``.
"""

import argparse
import os
import sys
import time

from . import __version__
from .asset_io import asset_status, import_assets
from .config import Config, resolve_work_dir
from .constants import (
    APP_NAME,
    ASSETS_DIR,
    DA1_FILE,
    DA2_FILE,
    AUTH_FILE,
    DISPLAY_NAME,
    FLASH_CHUNK_DEFAULT,
    TARGET_LABEL,
)
from .da import parse_partition_table
from .exploit import reboot_da
from .flash import parse_verify_resume
from .logger import close_log, configure, log, log_path
from .ops import (
    build_flash_plan,
    decode_expdb_file,
    dump_partition,
    expand_preset_tokens,
    log_plan,
    preflight,
    prepare_single_file_entry,
    report_preloader,
    report_vbmeta,
    run_flash,
    selftest,
)
from .ports import scan as scan_ports
from .session import Kl8Session


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def open_session(cfg, args, require_probe=True):
    """Create a session by attach or full unlock.  Returns session or None."""
    sess = Kl8Session(cfg, port=getattr(args, "port", None))
    if getattr(args, "attach", False):
        ok = sess.attach(getattr(args, "port", None))
    else:
        ok = sess.unlock(wait=getattr(args, "wait", None), auto_probe=require_probe)
    if not ok:
        sess.close()
        return None
    return sess


def print_partitions(parts):
    if not parts:
        log("partition table is empty")
        return
    log(f"  {'partition':24s} {'start':>12s} {'size':>12s}")
    for name, start, size in parts:
        log(f"  {name:24s} {start:#012x} {size:#012x}")


def cmd_ports(cfg, args):
    ports = scan_ports()
    if not ports:
        log("no serial ports found")
        return 0
    for p in ports:
        log(
            f"  {p['device']:8s} vid={p['vid'] if p['vid'] is None else format(p['vid'], '#06x')} "
            f"pid={p['pid'] if p['pid'] is None else format(p['pid'], '#06x')} "
            f"{p['kind']:22s} {p['description']}"
        )
    return 0


def cmd_setup(cfg, args):
    changed = False
    new_firmware = getattr(args, "firmware", None)
    new_port = getattr(args, "port", None)
    if new_firmware is not None:
        cfg.firmware = os.path.abspath(new_firmware) if new_firmware else ""
        changed = True
        if cfg.firmware and not os.path.isdir(cfg.firmware):
            log(f"note: directory does not exist yet: {cfg.firmware}")
    if new_port is not None:
        cfg.port = new_port.strip()
        changed = True
    if args.clear_port:
        cfg.port = ""
        changed = True
    if args.wait is not None:
        if args.wait <= 0:
            log("--wait must be positive")
            return 2
        cfg.wait = float(args.wait)
        changed = True
    if args.flash_chunk is not None:
        if args.flash_chunk <= 0:
            log("--flash-chunk must be positive")
            return 2
        cfg.flash_chunk = int(args.flash_chunk)
        changed = True
    if args.auth_file is not None:
        path = os.path.abspath(args.auth_file) if args.auth_file else ""
        if path and not os.path.isfile(path):
            log(f"auth file not found: {path}")
            return 2
        cfg.auth_file = path
        changed = True
    if changed:
        path = cfg.save()
        log(f"configuration saved: {path}")
    log(f"  work dir    : {cfg.work_dir}")
    log(f"  firmware    : {cfg.firmware or '(not set)'}")
    log(f"  port        : {cfg.port or '(auto)'}")
    log(f"  wait        : {cfg.wait:.0f}s")
    log(f"  flash chunk : {cfg.flash_chunk:#x}")
    log(f"  auth file   : {cfg.auth_file or '(local v5_auth)'}")
    log(f"  asset dir   : {ASSETS_DIR}")
    log(f"  DA1 asset   : {DA1_FILE}")
    log(f"  DA2 asset   : {DA2_FILE}")
    log(f"  auth asset  : {AUTH_FILE}")
    return 0


def cmd_assets(cfg, args):
    action = getattr(args, "assets_cmd", None) or "status"
    if action == "import":
        sources = {}
        if getattr(args, "da1", None):
            sources["da1.bin"] = args.da1
        if getattr(args, "da2", None):
            sources["da2.bin"] = args.da2
        if getattr(args, "auth", None):
            sources["v5_auth"] = args.auth
        if not sources:
            log("assets import: pass at least one of --da1, --da2, --auth")
            return 2
        try:
            copied, errors = import_assets(sources)
        except OSError as exc:
            log(f"assets import: write failed: {exc}")
            log("hint: set KL8RESCUE_ASSETS_DIR to a writable directory and rerun")
            return 1
        for err in errors:
            log(f"assets import: {err}")
        if errors:
            return 1
        for name in copied:
            log(f"installed {name} -> {os.path.join(ASSETS_DIR, name)}")
        missing = [row["name"] for row in asset_status() if not row["present"]]
        if missing:
            log("still missing: " + ", ".join(missing))
            return 1
        log("assets import: all three files present and hash-verified")
        return 0

    rows = asset_status()
    log(f"asset dir: {ASSETS_DIR}")
    all_ok = True
    for row in rows:
        if not row["present"]:
            state = "MISSING"
        elif row["ok"]:
            state = "OK"
        else:
            state = "MISMATCH"
        log(f"  {row['name']:10s} {state:8s} {row['path']}")
        if row["present"]:
            log(f"    size={row['size']} sha256={row['actual']}")
        else:
            log(f"    expected sha256={row['want']}")
        all_ok = all_ok and row["ok"]
    if not all_ok:
        log("  import from your own stock firmware: "
            "kl8rescue assets import --da1 <path> --da2 <path> --auth <path>")
        log("  see kl8rescue/assets/README.md (vendor binaries are not distributed with this repository)")
        return 1
    log("assets: PASS")
    return 0


def cmd_preflight(cfg, args):
    fw = getattr(args, "firmware", None) or cfg.firmware
    res = preflight(cfg, firmware=fw)
    return 0 if res["ok"] else 1


def cmd_selftest(cfg, args):
    return 0 if selftest(cfg, firmware=cfg.firmware or None) else 1


def cmd_unlock(cfg, args):
    sess = Kl8Session(cfg, port=getattr(args, "port", None))
    try:
        ok = sess.unlock(wait=args.wait, auto_probe=not args.no_probe, recover=not args.no_recover)
        if not ok:
            return 1
        if sess.probe_result:
            log(
                f"probe: storage={sess.probe_result.get('storage')} "
                f"partitions={len(sess.probe_result.get('parts', []))} "
                f"sla_enabled={sess.probe_result.get('sla_enabled')}"
            )
        return 0
    finally:
        sess.close()


def cmd_probe(cfg, args):
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        res = sess.probe_result or sess.probe()
        log(f"probe: ok={res.get('ok')} storage={res.get('storage')} sla_enabled={res.get('sla_enabled')}")
        print_partitions(res.get("parts", []))
        return 0 if res.get("ok") else 1
    finally:
        sess.close()


def cmd_partitions(cfg, args):
    if args.cached:
        path = os.path.join(cfg.state_dir, "partition_table.xml")
        if not os.path.isfile(path):
            log(f"no cached partition table at {path}; run probe or unlock first")
            return 1
        with open(path, "rb") as fh:
            parts = parse_partition_table(fh.read())
        print_partitions(parts)
        return 0
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        parts = sess.cache.get("parts") or sess.probe().get("parts", [])
        print_partitions(parts)
        return 0 if parts else 1
    finally:
        sess.close()


def cmd_flash(cfg, args):
    specs = expand_preset_tokens(args.items)
    log(f"flash: selection tokens: {', '.join(specs)}")
    # A dry run must not create multi-GiB raw caches just to print the plan.
    # It still validates scatter selection and static entry fields.
    prepare = not args.dry_run
    plan = build_flash_plan(cfg, args.items, prepare=prepare)
    if not plan["ok"]:
        log(f"flash: cannot build plan: {plan['reason']}")
        return 1
    entries = plan["entries"]
    log_plan(entries, plan["total_upload"])
    if args.dry_run:
        from .unsparse import is_sparse_image

        sparse = [
            e.name for e in entries
            if e.file_path and is_sparse_image(e.file_path)
        ]
        if sparse:
            log(
                "flash: note - sparse images expand to raw on a real run: "
                + ", ".join(sparse)
            )
        from .flash import precheck_entries

        ok, problems = precheck_entries(entries, force_vbmeta=args.force_vbmeta)
        for p in problems:
            log(f"  REFUSED: {p}")
        log("flash: dry run; nothing written (static precheck "
            + ("PASS)" if ok else "FAIL, a real run would refuse)"))
        return 0 if ok else 1
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        ok = run_flash(
            sess,
            entries,
            cfg,
            verify=args.verify,
            resume=parse_verify_resume(args.verify_resume),
            force_vbmeta=args.force_vbmeta,
        )
        if not ok:
            log("flash: FAILED or refused; see log above")
            return 1
        if args.reboot:
            reboot_da(sess.da)
        return 0
    finally:
        sess.close()


def cmd_flash_file(cfg, args):
    plan = prepare_single_file_entry(cfg, args.partition, args.file)
    if not plan["ok"]:
        log(f"flash-file: {plan['reason']}")
        return 1
    entries = plan["entries"]
    log_plan(entries, plan["total_upload"])
    if args.dry_run:
        from .flash import precheck_entries

        ok, problems = precheck_entries(entries, force_vbmeta=args.force_vbmeta)
        for p in problems:
            log(f"  REFUSED: {p}")
        log("flash-file: dry run; nothing written (static precheck "
            + ("PASS)" if ok else "FAIL, a real run would refuse)"))
        return 0 if ok else 1
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        ok = run_flash(
            sess,
            entries,
            cfg,
            verify=args.verify,
            force_vbmeta=args.force_vbmeta,
        )
        if not ok:
            log("flash-file: FAILED or refused; see log above")
            return 1
        if args.reboot:
            reboot_da(sess.da)
        return 0
    finally:
        sess.close()


def cmd_verify(cfg, args):
    plan = build_flash_plan(cfg, args.items, prepare=True)
    if not plan["ok"]:
        log(f"verify: cannot build plan: {plan['reason']}")
        return 1
    entries = plan["entries"]
    log_plan(entries, plan["total_upload"])
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        from .flash import verify_entries

        ok = verify_entries(
            sess.da,
            entries,
            resume=parse_verify_resume(args.resume),
            dumps_dir=cfg.dumps_dir,
        )
        log("verify: " + ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    finally:
        sess.close()


def cmd_dump(cfg, args):
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        res = dump_partition(
            sess,
            cfg,
            args.partition,
            out=args.out,
            offset=args.offset,
            length=args.length,
            region=args.region,
        )
        if not res.get("ok"):
            log(f"dump: {res.get('reason')}")
            return 1
        return 0
    finally:
        sess.close()


def cmd_dump_expdb(cfg, args):
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        os.makedirs(cfg.dumps_dir, exist_ok=True)
        out_bin = args.out or os.path.join(cfg.dumps_dir, "expdb.bin")
        res = dump_partition(sess, cfg, args.partition, out=out_bin)
        if not res.get("ok"):
            log(f"dump-expdb: {res.get('reason')}")
            return 1
        out_txt = args.decode_out or os.path.join(cfg.dumps_dir, "expdb.decoded.txt")
        decode_expdb_file(res["path"], out_txt)
        return 0
    finally:
        sess.close()


def cmd_expdb_decode(cfg, args):
    if not os.path.isfile(args.file):
        log(f"expdb-decode: file not found: {args.file}")
        return 1
    decode_expdb_file(args.file, args.out)
    return 0


def cmd_vbmeta_check(cfg, args):
    if not os.path.isfile(args.file):
        log(f"vbmeta-check: file not found: {args.file}")
        return 1
    info = report_vbmeta(args.file)
    return 0 if info["ok"] else 1


def cmd_preloader_check(cfg, args):
    if not os.path.isfile(args.file):
        log(f"preloader-check: file not found: {args.file}")
        return 1
    info = report_preloader(args.file)
    return 0 if info["ok"] else 1


def cmd_reboot(cfg, args):
    sess = open_session(cfg, args)
    if sess is None:
        return 1
    try:
        if sess.via == "unlock":
            # open_session ran a fresh unlock+probe; rebooting the freshly
            # unlocked DA2 is still a valid way to leave DA mode.
            pass
        ok = reboot_da(sess.da)
        return 0 if ok else 1
    finally:
        sess.close()


def cmd_logs(cfg, args):
    if not os.path.isdir(cfg.logs_dir):
        log("no logs directory yet")
        return 0
    files = sorted(
        (f for f in os.listdir(cfg.logs_dir) if f.endswith(".log")),
        key=lambda f: os.path.getmtime(os.path.join(cfg.logs_dir, f)),
    )
    if not files:
        log("no log files")
        return 0
    for f in files[-10:]:
        p = os.path.join(cfg.logs_dir, f)
        log(f"  {f}  {os.path.getsize(p)} bytes")
    latest = os.path.join(cfg.logs_dir, files[-1])
    if args.tail > 0:
        log(f"--- tail {latest} ---")
        with open(latest, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        for line in lines[-args.tail:]:
            log("  " + line)
    return 0


def cmd_tui(cfg, args):
    from .tui import run_tui

    return run_tui(cfg)


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------
def _add_device_opts(p, attach=True):
    # SUPPRESS so a global --port given before the subcommand is not clobbered
    # by the subparser's default.
    p.add_argument("--port", default=argparse.SUPPRESS, help="serial port override (e.g. COM5)")
    p.add_argument("--wait", type=float, default=None, help="seconds to wait for preloader/BROM")
    if attach:
        p.add_argument("--attach", action="store_true",
                       help="attach to an already exploited DA2 instead of full unlock")


def build_parser():
    ap = argparse.ArgumentParser(
        prog=APP_NAME,
        description=f"{DISPLAY_NAME} {__version__} - {TARGET_LABEL} recovery console",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Run without a subcommand for the interactive TUI.\n"
            "Examples:\n"
            "  python -m kl8rescue assets status\n"
            "  python -m kl8rescue setup --firmware \"<stock-firmware-dir>\"\n"
            "  python -m kl8rescue preflight\n"
            "  python -m kl8rescue unlock --wait 300\n"
            "  python -m kl8rescue flash vbmeta --verify --reboot\n"
            "  python -m kl8rescue dump expdb\n"
            "  python -m kl8rescue vbmeta-check path\\to\\vbmeta.img\n"
        ),
    )
    ap.add_argument("--work-dir", default=None, help="work directory (default <project>/work or KL8RESCUE_HOME)")
    ap.add_argument("--firmware", default=None, help="stock firmware directory (overrides saved config for this run)")
    ap.add_argument("--port", default=None, help="serial port (overrides saved config for this run)")
    ap.add_argument("--verbose", action="store_true", help="print protocol detail to console as well as log")
    ap.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("tui", help="interactive menu (default)")
    p.set_defaults(func=cmd_tui)

    p = sub.add_parser("setup", help="set firmware directory / port / options (saved to config.json)")
    p.add_argument("--firmware", default=argparse.SUPPRESS, help="stock firmware directory")
    p.add_argument("--port", default=argparse.SUPPRESS, help="preferred DA port, e.g. COM5")
    p.add_argument("--clear-port", action="store_true", help="go back to auto port detection")
    p.add_argument("--wait", type=float, default=None, help="default wait for preloader/BROM (seconds)")
    p.add_argument("--flash-chunk", type=lambda x: int(x, 0), default=None, help="WRITE-FLASH chunk cap (default 0x10000)")
    p.add_argument("--auth-file", default=None, help="custom auth blob (default local v5_auth); empty string resets")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("assets", help="show or import local vendor assets (da1.bin, da2.bin, v5_auth)")
    asset_sub = p.add_subparsers(dest="assets_cmd")
    pa = asset_sub.add_parser("status", help="show asset paths, sizes and hash status (default)")
    pa.set_defaults(func=cmd_assets)
    pa = asset_sub.add_parser("import", help="verify and copy user-supplied asset files")
    pa.add_argument("--da1", default=None, help="path to stock da1.bin")
    pa.add_argument("--da2", default=None, help="path to stock da2.bin")
    pa.add_argument("--auth", default=None, help="path to working v5_auth blob")
    pa.set_defaults(func=cmd_assets)
    p.set_defaults(func=cmd_assets)

    p = sub.add_parser("ports", help="list serial ports and classify MediaTek VCOM endpoints")
    p.set_defaults(func=cmd_ports)

    p = sub.add_parser("preflight", help="offline check of firmware directory and local assets")
    p.add_argument("--firmware", default=argparse.SUPPRESS, help="override firmware directory")
    p.set_defaults(func=cmd_preflight)

    p = sub.add_parser("selftest", help="offline self-check (assets, exploit artifacts, synthetic checks)")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("unlock", help="full chain: preloader/BROM -> auth -> DA1 -> DA2 -> exploit -> probe")
    _add_device_opts(p, attach=False)
    p.add_argument("--no-probe", action="store_true", help="skip GET-HW-INFO/PT/DA.SLA after exploit")
    p.add_argument("--no-recover", action="store_true", help="require BROM already up (skip preloader WDT reset)")
    p.set_defaults(func=cmd_unlock)

    p = sub.add_parser("probe", help="probe DA2 (GET-HW-INFO, READ-PARTITION-TABLE, DA.SLA)")
    _add_device_opts(p)
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("partitions", help="show partition table from live DA2 or cached state")
    _add_device_opts(p)
    p.add_argument("--cached", action="store_true", help="use work/state/partition_table.xml (no device)")
    p.set_defaults(func=cmd_partitions)

    p = sub.add_parser("flash", help="flash stock scatter images (presets or partition names)")
    p.add_argument("items", nargs="+", help="preset(s) (preloader, vbmeta, bootchain, full, all) or partition names")
    _add_device_opts(p)
    p.add_argument("--verify", action="store_true", help="READ-FLASH verify after flashing")
    p.add_argument("--verify-resume", default="", help="PART=OFFSET,... resume verify mid-partition")
    p.add_argument("--force-vbmeta", action="store_true",
                   help="allow writing a vbmeta that fails the AVB self-hash/flags check")
    p.add_argument("--reboot", action="store_true", help="CMD:REBOOT IMMEDIATE after success")
    p.add_argument("--dry-run", action="store_true", help="prepare images and print the plan, no device access")
    p.set_defaults(func=cmd_flash)

    p = sub.add_parser("flash-file", help="flash an arbitrary local file to one partition")
    p.add_argument("partition", help="scatter partition name (e.g. boot_a, vbmeta_a)")
    p.add_argument("file", help="local image file")
    _add_device_opts(p)
    p.add_argument("--verify", action="store_true", help="READ-FLASH verify after flashing")
    p.add_argument("--force-vbmeta", action="store_true", help="allow a vbmeta that fails the AVB check")
    p.add_argument("--reboot", action="store_true", help="CMD:REBOOT IMMEDIATE after success")
    p.add_argument("--dry-run", action="store_true", help="print the plan, no device access")
    p.set_defaults(func=cmd_flash_file)

    p = sub.add_parser("verify", help="READ-FLASH verify selected stock partitions against the firmware")
    p.add_argument("items", nargs="+", help="preset(s) or partition names")
    _add_device_opts(p)
    p.add_argument("--resume", default="", help="PART=OFFSET,... resume verify mid-partition")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("dump", help="dump a partition (or range) via READ-FLASH")
    p.add_argument("partition", help="partition name from the DA partition table (e.g. expdb)")
    _add_device_opts(p)
    p.add_argument("--out", default=None, help="output file (default work/dumps/<part>_<off>_<len>.bin)")
    p.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="offset inside partition")
    p.add_argument("--length", type=lambda x: int(x, 0), default=0, help="length (0 = to end of partition)")
    p.add_argument("--region", default=None, help="region xml override (default UFS-LUA2)")
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("dump-expdb", help="dump the expdb partition and decode its text clusters")
    _add_device_opts(p)
    p.add_argument("--partition", default="expdb", help="expdb partition name (default expdb)")
    p.add_argument("--out", default=None, help="dump output file (default work/dumps/expdb.bin)")
    p.add_argument("--decode-out", default=None, help="decoded text path (default work/dumps/expdb.decoded.txt)")
    p.set_defaults(func=cmd_dump_expdb)

    p = sub.add_parser("expdb-decode", help="offline: decode an expdb dump file")
    p.add_argument("file", help="expdb dump file")
    p.add_argument("--out", default=None, help="decoded text output path")
    p.set_defaults(func=cmd_expdb_decode)

    p = sub.add_parser("vbmeta-check", help="offline: AVB0 self-hash and flags check")
    p.add_argument("file", help="vbmeta image file")
    p.set_defaults(func=cmd_vbmeta_check)

    p = sub.add_parser("preloader-check", help="offline: UFS_BOOT wrapper / raw preloader check")
    p.add_argument("file", help="preloader image file")
    p.set_defaults(func=cmd_preloader_check)

    p = sub.add_parser("reboot", help="send CMD:REBOOT IMMEDIATE to DA2")
    _add_device_opts(p)
    p.set_defaults(func=cmd_reboot)

    p = sub.add_parser("logs", help="list recent logs and optionally tail the latest")
    p.add_argument("--tail", type=int, default=20, help="lines of the latest log to print (0 = none)")
    p.set_defaults(func=cmd_logs)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        args = ap.parse_args((argv or []) + ["tui"])
    cfg = Config.load(resolve_work_dir(args.work_dir))
    if args.firmware:
        cfg.firmware = os.path.abspath(args.firmware)
    if args.port:
        cfg.port = args.port
    cfg.ensure_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    logfile = os.path.join(cfg.logs_dir, f"kl8rescue-{stamp}.log")
    configure(logfile, verbose=args.verbose, console=True)
    rc = 1
    try:
        log(f"=== {APP_NAME} {__version__} cmd={args.cmd or 'tui'} work={cfg.work_dir}")
        rc = args.func(cfg, args)
    except KeyboardInterrupt:
        log("interrupted by user")
        rc = 130
    except Exception as exc:  # noqa: BLE001 - top-level guard prints a clean error
        import traceback

        log(f"fatal: {type(exc).__name__}: {exc}")
        traceback.print_exc()
        rc = 1
    finally:
        lp = log_path()
        if lp:
            log(f"=== exit code {rc} log={lp}")
        close_log()
    return int(rc)
