"""One live device session: unlock chain + DA handle + probe state.

``Kl8Session.unlock()`` performs the complete powered-off -> exploited-DA2
chain on a single serial handle (no subprocesses, no port hopping):

    wait preloader/BROM
      -> handshake -> SEND_AUTH(v5_auth) -> SEND_DA(da1.bin @0x02000000)
      -> JUMP_DA -> DA1 init (runtime/host/init-hw/host-info)
      -> BOOT-TO stock DA2 @0x40000000 (0x400 chunks, signature stripped)
      -> SECURITY-SET-FLASH-POLICY overflow exploit (block A installer)
      -> optional probe: GET-HW-INFO, READ-PARTITION-TABLE, DA.SLA

``Kl8Session.attach(port)`` skips the chain and connects to an already
exploited DA2 (for example after a previous run was interrupted).  It still
runs the probe and requires ``DA.SLA == ENABLED`` before returning success.

Only one process may hold a KL8 VCOM port at a time.  A failed unlock leaves
the device in an unknown state: power-cycle it before retrying.
"""

import os

from . import brom
from .asset_io import file_sha256, verify_assets
from .constants import (
    AUTH_FILE,
    DA1_ADDR,
    DA1_FILE,
    DA2_FILE,
    HW_CODE_FULL,
)
from .da import Da, ack_initial_start, boot_da2, da1_init
from .exploit import (
    load_exploit_artifacts,
    probe_block_a,
    run_exploit,
    validate_exploit_artifacts,
)
from .flash import new_cache
from .logger import log


def verify_bundled_assets(check_hashes=True):
    """Check local vendor assets + embedded shellcode (legacy function name)."""
    problems = verify_assets(check_hashes=check_hashes)
    # Exploit shellcode is embedded in constants.py; validate lengths/hashes.
    try:
        load_exploit_artifacts()
        validate_exploit_artifacts()
    except ValueError as exc:
        problems.append(f"embedded exploit artifact invalid: {exc}")
    return problems


class Kl8Session:
    def __init__(self, cfg, port=None):
        self.cfg = cfg
        self.port = port or cfg.port or ""
        self.da = None
        self.port_used = None
        self.cache = new_cache()
        self.probe_result = None
        self.via = ""  # "unlock" or "attach"

    # -- lifecycle ---------------------------------------------------------
    def close(self):
        if self.da is not None:
            try:
                brom.safe_close(self.da.ser)
            except Exception:
                pass
            self.da = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    @property
    def is_open(self):
        return self.da is not None

    def auth_path(self):
        path = self.cfg.auth_file or AUTH_FILE
        if not os.path.isfile(path):
            raise FileNotFoundError(f"auth file not found: {path}")
        return path

    # -- full power-off chain ---------------------------------------------
    def unlock(self, wait=None, recover=True, auto_probe=True):
        """Run the complete chain.  Returns True only if DA2 is exploited."""
        wait = float(self.cfg.wait if wait is None else wait)
        if self.da is not None:
            log("unlock: session already open; close it first")
            return False
        problems = verify_bundled_assets()
        if problems:
            for p in problems:
                log(f"unlock: {p}")
            return False
        auth = self.auth_path()
        log(f"unlock: auth={auth} sha256={file_sha256(auth)[:16]}...")
        log("unlock: waiting for preloader (0E8D:2000) or BROM (0E8D:0003)")
        log(f"unlock: connect the powered-off device now (timeout {wait:.0f}s)")

        ser = None
        try:
            if recover:
                ser = brom.wait_any_brom(wait)
            else:
                ser = brom.open_brom()
            if ser is None:
                log("unlock: no BROM endpoint appeared")
                return False

            hw = brom.get_hw(ser)
            log("BROM HW_CODE: " + (hw.hex() if hw else "None"))
            if hw != HW_CODE_FULL:
                log("unlock: unexpected BROM HW code; refusing to continue")
                brom.safe_close(ser)
                return False
            tc = brom.get_target_config(ser)
            log("BROM TARGET_CONFIG: " + (tc.hex() if tc else "None"))

            if not brom.send_auth(ser, auth):
                log("unlock: SEND_AUTH rejected")
                brom.safe_close(ser)
                return False
            log("SEND_AUTH result: ACCEPTED")

            if not brom.send_da(ser, DA1_FILE, DA1_ADDR):
                log("unlock: SEND_DA rejected")
                brom.safe_close(ser)
                return False
            log("SEND_DA result: ACCEPTED")

            if not brom.jump_da(ser, DA1_ADDR):
                log("unlock: JUMP_DA failed")
                brom.safe_close(ser)
                return False

            da = Da.wrap(ser)
            self.da = da
            self.port_used = "BROM/DA1 serial handle"
            self.via = "unlock"

            if not da1_init(da):
                log("unlock: DA1 did not complete init")
                self.close()
                return False

            if not boot_da2(da, DA2_FILE):
                log("unlock: BOOT-TO DA2 failed")
                self.close()
                return False

            # DA2 may re-emit CMD:START; consume it only if bytes are waiting.
            try:
                if getattr(da.ser, "in_waiting", 0):
                    ack_initial_start(da, timeout=1.0)
            except Exception:
                pass

            if not run_exploit(da):
                log("unlock: exploit FAILED; device state unknown (power-cycle before retry)")
                self.close()
                return False

            if auto_probe:
                result = self.probe()
                if not result["ok"]:
                    log("unlock: DA2 is exploited but probe reported failures")
                    return False
            log("unlock: DA2 is up with SLA enabled")
            return True
        except Exception as exc:  # noqa: BLE001 - one bad USB event must not crash the CLI
            log(f"unlock: exception {type(exc).__name__}: {exc}")
            self.close()
            return False

    # -- attach to already-exploited DA2 ----------------------------------
    def attach(self, port=None):
        """Open an already-exploited DA2 and verify it with the block A probe."""
        port = port or self.port or self.cfg.port
        if not port:
            detected = brom.find_da_port()
            if not detected:
                log("attach: no DA port (0E8D:2001) found; pass --port")
                return False
            port = detected
        log(f"attach: opening {port} (expected: already exploited DA2)")
        try:
            da = Da(port)
        except Exception as exc:  # noqa: BLE001
            log(f"attach: open {port} failed: {type(exc).__name__}: {exc}")
            return False
        self.da = da
        self.port_used = port
        self.via = "attach"
        try:
            result = self.probe()
        except Exception as exc:  # noqa: BLE001
            log(f"attach: probe raised {type(exc).__name__}: {exc}")
            result = {"ok": False}
        if not result.get("ok"):
            log("attach: probe failed; port is not an exploited KL8 DA2")
            self.close()
            return False
        return True

    # -- probe -------------------------------------------------------------
    def probe(self):
        if self.da is None:
            log("probe: no open session")
            return {"ok": False}
        result = probe_block_a(self.da, self.cfg.state_dir)
        self.probe_result = result
        # Seed the flash cache from the probe so the next flash does not re-ask.
        if result.get("hwinfo"):
            self.cache["hw"] = result["hwinfo"]
        if result.get("parts"):
            pt_path = os.path.join(self.cfg.state_dir, "partition_table.xml")
            try:
                with open(pt_path, "rb") as fh:
                    self.cache["pt"] = fh.read()
            except OSError:
                pass
            self.cache["parts"] = result["parts"]
        return result
