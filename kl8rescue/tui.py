"""Interactive ANSI TUI for kl8rescue.

No third-party TUI dependency: a small screen-clear + arrow-key menu built on
ANSI escapes and ``msvcrt`` on Windows (``termios`` fallback elsewhere).
Long-running operations leave the menu, stream the normal logger output and
wait for Enter before returning to the menu.

The TUI keeps one :class:`Kl8Session` alive between actions so "Bring up DA"
is only needed once per device connection.
"""

import os
import sys

from . import __version__
from .constants import DISPLAY_NAME, PRESETS, TARGET_LABEL
from .exploit import reboot_da
from .flash import parse_verify_resume
from .logger import log, log_path
from .ops import (
    build_flash_plan,
    decode_expdb_file,
    dump_partition,
    log_plan,
    preflight,
    prepare_single_file_entry,
    report_preloader,
    report_vbmeta,
    run_flash,
    selftest,
)
from .session import Kl8Session

# ---------------------------------------------------------------------------
# terminal primitives
# ---------------------------------------------------------------------------

def clear_screen():
    sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.flush()


def hide_cursor():
    sys.stdout.write("\x1b[?25l")
    sys.stdout.flush()


def show_cursor():
    sys.stdout.write("\x1b[?25h")
    sys.stdout.flush()


def _read_key_posix():
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            seq = ""
            # Read up to 2 more bytes without blocking forever.
            import select

            while len(seq) < 2 and select.select([sys.stdin], [], [], 0.02)[0]:
                seq += sys.stdin.read(1)
            if seq == "[A":
                return "up"
            if seq == "[B":
                return "down"
            return "esc"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if ch in ("\r", "\n"):
        return "enter"
    if ch == "\x08" or ch == "\x7f":
        return "backspace"
    if ch == " ":
        return "space"
    if ch == "\x03":
        raise KeyboardInterrupt
    return ch.lower()


def read_key():
    """Return 'up'/'down'/'enter'/'esc'/'backspace'/'space' or a lowercase char."""
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            ch2 = msvcrt.getwch()
            return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(ch2, "other")
        if ch == "\r":
            return "enter"
        if ch == "\x1b":
            return "esc"
        if ch in ("\x08", "\x7f"):
            return "backspace"
        if ch == " ":
            return "space"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch.lower()
    return _read_key_posix()


# ---------------------------------------------------------------------------
# TUI application
# ---------------------------------------------------------------------------
class Tui:
    def __init__(self, cfg):
        self.cfg = cfg
        self.session = None
        self.running = True

    # -- chrome ------------------------------------------------------------
    def session_label(self):
        if self.session and self.session.is_open:
            return f"LIVE ({self.session.via}: {self.session.port_used})"
        return "offline"

    def banner(self):
        fw = self.cfg.firmware or "(not set)"
        if len(fw) > 54:
            fw = "..." + fw[-51:]
        return (
            f"{DISPLAY_NAME} {__version__}  |  {TARGET_LABEL}\n"
            f"firmware: {fw}\n"
            f"session : {self.session_label()}   work: {self.cfg.work_dir}"
        )

    def select(self, title, items, index=0, footer="Up/Down move, Enter select, Esc back"):
        hide_cursor()
        try:
            while True:
                clear_screen()
                print(self.banner())
                print()
                print(title)
                print("-" * min(78, max(40, len(title))))
                for i, it in enumerate(items):
                    mark = " > " if i == index else "   "
                    print(f"{mark}{it}")
                print()
                print(footer)
                k = read_key()
                if k == "up":
                    index = (index - 1) % len(items)
                elif k == "down":
                    index = (index + 1) % len(items)
                elif k == "enter":
                    return index
                elif k == "esc":
                    return None
                elif k.isdigit():
                    n = int(k)
                    if 1 <= n <= len(items):
                        return n - 1
        finally:
            show_cursor()

    def prompt(self, label, default=""):
        suffix = f" [{default}]" if default else ""
        try:
            val = input(f"{label}{suffix}: ").strip().strip('"').strip("'")
        except EOFError:
            return default
        return val or default

    def confirm(self, question):
        try:
            ans = input(f"{question} [y/N]: ").strip().lower()
        except EOFError:
            return False
        return ans in ("y", "yes")

    def run_action(self, fn):
        """Run an action outside the menu, streaming logs, then pause."""
        clear_screen()
        print(self.banner())
        print()
        try:
            fn()
        except KeyboardInterrupt:
            log("action interrupted by user")
            self.close_session()
        except Exception as exc:  # noqa: BLE001 - show error instead of crashing TUI
            log(f"action error: {type(exc).__name__}: {exc}")
        print()
        try:
            input("Press Enter to return...")
        except EOFError:
            pass

    # -- session management -------------------------------------------------
    def close_session(self):
        if self.session is not None:
            self.session.close()
            self.session = None

    def ensure_session(self, ask=True):
        """Return an open session, connecting first if needed."""
        if self.session and self.session.is_open:
            return self.session
        if not ask:
            return None
        choice = self.select(
            "No live DA session. Connect how?",
            [
                "Unlock from power-off (full chain, then exploit + probe)",
                "Attach to an already exploited DA2",
                "Cancel",
            ],
        )
        if choice is None or choice == 2:
            return None
        sess = Kl8Session(self.cfg)
        ok = False
        if choice == 0:
            log("Connect the powered-off device now (preloader or BROM mode).")
            ok = sess.unlock(wait=self.cfg.wait, auto_probe=True)
        else:
            port = self.cfg.port or None
            ok = sess.attach(port)
        if not ok:
            sess.close()
            return None
        self.session = sess
        return sess

    def show_probe(self, res):
        log(
            f"probe: ok={res.get('ok')} storage={res.get('storage')} "
            f"partitions={len(res.get('parts', []))} sla_enabled={res.get('sla_enabled')}"
        )
        if res.get("sla"):
            log("  DA.SLA: " + res["sla"])

    # -- setup / offline ----------------------------------------------------
    def action_setup(self):
        cur = self.cfg.firmware or ""
        path = self.prompt("Stock firmware directory", cur)
        if not path:
            log("no path entered; unchanged")
            return
        if not os.path.isdir(path):
            log(f"directory not found: {path}")
            return
        self.cfg.firmware = os.path.abspath(path)
        saved = self.cfg.save()
        log(f"firmware saved: {self.cfg.firmware}")
        log(f"config: {saved}")

    def action_preflight(self):
        preflight(self.cfg)

    def action_selftest(self):
        selftest(self.cfg, firmware=self.cfg.firmware or None)

    def action_view_log(self):
        lp = log_path()
        if not lp or not os.path.isfile(lp):
            log("no active log file")
            return
        with open(lp, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        log(f"--- last 60 lines of {lp} ---")
        for line in lines[-60:]:
            print("  " + line)

    # -- device actions -----------------------------------------------------
    def action_bringup(self):
        if self.session and self.session.is_open:
            log("session already open; closing it first")
            self.session.close()
            self.session = None
        sess = Kl8Session(self.cfg)
        log("Connect the powered-off device now (preloader or BROM mode).")
        ok = sess.unlock(wait=self.cfg.wait, auto_probe=True)
        if not ok:
            log("bring-up failed (see log above); power-cycle before retrying")
            sess.close()
            return
        self.session = sess
        log("DA2 is up and exploited (SLA enabled)")
        if sess.probe_result:
            self.show_probe(sess.probe_result)

    def action_probe(self):
        sess = self.ensure_session()
        if sess is None:
            return
        self.show_probe(sess.probe())

    def action_partitions(self):
        sess = self.ensure_session()
        if sess is None:
            return
        parts = sess.cache.get("parts") or sess.probe().get("parts", [])
        log(f"{len(parts)} partitions:")
        for name, start, size in parts:
            print(f"  {name:24s} start={start:#012x} size={size:#012x}")

    def _flash_flow(self, specs):
        plan = build_flash_plan(self.cfg, specs, prepare=True)
        if not plan["ok"]:
            log(f"cannot build plan: {plan['reason']}")
            return
        entries = plan["entries"]
        log_plan(entries, plan["total_upload"])
        print()
        if not self.confirm(f"Write {len(entries)} partition(s), {plan['total_upload'] / 1048576.0:.1f} MiB?"):
            log("cancelled")
            return
        sess = self.ensure_session()
        if sess is None:
            return
        verify = self.confirm("Verify by READ-FLASH readback after writing?")
        ok = run_flash(
            sess,
            entries,
            self.cfg,
            verify=verify,
            resume={},
            force_vbmeta=False,
        )
        if not ok:
            log("flash FAILED or refused")
            return
        log("flash OK")
        if self.confirm("Send CMD:REBOOT IMMEDIATE now?"):
            reboot_da(sess.da)
            self.close_session()

    def action_recovery_menu(self):
        items = [
            "Fix preloader (wrapped preloader -> preloader, preloader_backup)",
            "Restore vbmeta set (vbmeta_a, vbmeta_system_a, vbmeta_vendor_a)",
            "Restore boot chain (vbmeta set + boot_a, vendor_boot_a, init_boot_a, dtbo_a)",
            "Back",
        ]
        choice = self.select("Recovery quick actions", items)
        if choice is None or choice == 3:
            return
        preset = ("preloader", "vbmeta", "bootchain")[choice]
        self.run_action(lambda: self._flash_flow([preset]))

    def action_flash_stock(self):
        presets = list(PRESETS.keys())
        items = []
        for p in presets:
            targets = PRESETS[p]
            if targets and targets[0] == "all":
                desc = "all downloadable partitions (includes userdata)"
            elif targets and str(targets[0]).startswith("@all"):
                desc = "all downloadable except userdata"
            else:
                desc = ", ".join(targets)
            items.append(f"{p:10s}  {desc}")
        items.append("custom: type partition names (comma separated)")
        items.append("Back")
        choice = self.select("Flash stock images", items)
        if choice is None or choice == len(items) - 1:
            return
        if choice == len(presets):
            raw = self.prompt("Partition names or presets (comma separated)", "vbmeta")
            if not raw:
                return
            specs = [raw]
        else:
            specs = [presets[choice]]
        self.run_action(lambda: self._flash_flow(specs))

    def action_flash_file(self):
        def run():
            part = self.prompt("Target partition (scatter name)", "")
            if not part:
                log("no partition entered")
                return
            path = self.prompt("Local image file", "")
            if not path:
                log("no file entered")
                return
            plan = prepare_single_file_entry(self.cfg, part, path)
            if not plan["ok"]:
                log(f"cannot build plan: {plan['reason']}")
                return
            entries = plan["entries"]
            log_plan(entries, plan["total_upload"])
            print()
            if not self.confirm(f"Write {os.path.basename(path)} to {part}?"):
                log("cancelled")
                return
            sess = self.ensure_session()
            if sess is None:
                return
            ok = run_flash(sess, entries, self.cfg, verify=self.confirm("Verify afterwards?"))
            if ok:
                log("flash-file OK")
                if self.confirm("Send CMD:REBOOT IMMEDIATE now?"):
                    reboot_da(sess.da)
                    self.close_session()
            else:
                log("flash-file FAILED or refused")

        self.run_action(run)

    def action_verify(self):
        def run():
            raw = self.prompt("Partitions or preset to verify", "vbmeta")
            if not raw:
                return
            plan = build_flash_plan(self.cfg, [raw], prepare=True)
            if not plan["ok"]:
                log(f"cannot build plan: {plan['reason']}")
                return
            entries = plan["entries"]
            log_plan(entries, plan["total_upload"])
            sess = self.ensure_session()
            if sess is None:
                return
            from .flash import verify_entries

            resume = {}
            extra = self.prompt("Resume spec PART=OFFSET (blank = none)", "")
            if extra:
                try:
                    resume = parse_verify_resume(extra)
                except ValueError as exc:
                    log(str(exc))
                    return
            ok = verify_entries(sess.da, entries, resume=resume, dumps_dir=self.cfg.dumps_dir)
            log("verify: " + ("PASS" if ok else "FAIL"))

        self.run_action(run)

    def action_dump(self):
        def run():
            part = self.prompt("Partition to dump", "expdb")
            if not part:
                return
            off = self.prompt("Offset inside partition (hex/dec)", "0")
            length = self.prompt("Length (0 = whole partition)", "0")
            try:
                offset = int(off, 0)
                ln = int(length, 0)
            except ValueError:
                log("bad numeric value")
                return
            out = self.prompt("Output file (blank = auto in work/dumps)", "")
            sess = self.ensure_session()
            if sess is None:
                return
            res = dump_partition(sess, self.cfg, part, out=out or None, offset=offset, length=ln)
            if not res.get("ok"):
                log(f"dump failed: {res.get('reason')}")

        self.run_action(run)

    def action_dump_expdb(self):
        def run():
            sess = self.ensure_session()
            if sess is None:
                return
            os.makedirs(self.cfg.dumps_dir, exist_ok=True)
            out_bin = os.path.join(self.cfg.dumps_dir, "expdb.bin")
            res = dump_partition(sess, self.cfg, "expdb", out=out_bin)
            if not res.get("ok"):
                log(f"dump failed: {res.get('reason')}")
                return
            out_txt = os.path.join(self.cfg.dumps_dir, "expdb.decoded.txt")
            decode_expdb_file(res["path"], out_txt)

        self.run_action(run)

    def action_offline_tools(self):
        items = [
            "Check vbmeta image (AVB0 self-hash + flags)",
            "Check preloader image (UFS_BOOT wrapper / raw)",
            "Decode expdb dump file",
            "Back",
        ]
        choice = self.select("Offline tools", items)
        if choice is None or choice == 3:
            return

        def run():
            if choice == 0:
                path = self.prompt("vbmeta image path", "")
                if path:
                    if not os.path.isfile(path):
                        log(f"file not found: {path}")
                    else:
                        report_vbmeta(path)
            elif choice == 1:
                path = self.prompt("preloader image path", "")
                if path:
                    if not os.path.isfile(path):
                        log(f"file not found: {path}")
                    else:
                        report_preloader(path)
            else:
                path = self.prompt("expdb dump path", "")
                if path:
                    if not os.path.isfile(path):
                        log(f"file not found: {path}")
                    else:
                        out = self.prompt("Decoded text output (blank = next to input)", "")
                        decode_expdb_file(path, out or None)

        self.run_action(run)

    def action_reboot(self):
        def run():
            sess = self.ensure_session()
            if sess is None:
                return
            if not self.confirm("Send CMD:REBOOT IMMEDIATE to DA2?"):
                log("cancelled")
                return
            reboot_da(sess.da)
            self.close_session()

        self.run_action(run)

    # -- main loop ----------------------------------------------------------
    def main_menu(self):
        items = [
            "Setup firmware folder",
            "Preflight firmware",
            "Bring up DA (unlock + exploit + probe)",
            "Probe DA / show partitions",
            "Recovery quick actions (preloader / vbmeta / boot chain)",
            "Flash stock images",
            "Flash custom file",
            "Verify readback",
            "Dump region / partition",
            "Dump + decode expdb",
            "Offline tools (vbmeta / preloader / expdb)",
            "Reboot DA",
            "Selftest",
            "View log",
            "Exit",
        ]
        index = 2 if not self.cfg.firmware else 1
        while self.running:
            choice = self.select("Main menu", items, index=index)
            if choice is None:
                continue
            index = choice
            if choice == 0:
                self.run_action(self.action_setup)
            elif choice == 1:
                self.run_action(self.action_preflight)
            elif choice == 2:
                self.run_action(self.action_bringup)
            elif choice == 3:
                self.run_action(self.action_probe)
            elif choice == 4:
                self.action_recovery_menu()
            elif choice == 5:
                self.action_flash_stock()
            elif choice == 6:
                self.action_flash_file()
            elif choice == 7:
                self.action_verify()
            elif choice == 8:
                self.action_dump()
            elif choice == 9:
                self.action_dump_expdb()
            elif choice == 10:
                self.action_offline_tools()
            elif choice == 11:
                self.action_reboot()
            elif choice == 12:
                self.run_action(self.action_selftest)
            elif choice == 13:
                self.run_action(self.action_view_log)
            elif choice == 14:
                self.running = False
        self.close_session()


def run_tui(cfg):
    tui = Tui(cfg)
    try:
        tui.main_menu()
    except KeyboardInterrupt:
        pass
    finally:
        tui.close_session()
        clear_screen()
    return 0
