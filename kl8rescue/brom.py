"""BROM / preloader serial protocol for the MT6835 (KL8).

This is the low-level transport layer: handshake, 32-bit read/write, the
SEND_AUTH / SEND_DA / JUMP_DA commands used to bring up the stock DA1, and the
preloader -> BROM watchdog-reset sequence.

Protocol summary (all commands are big-endian echoed):
  0xFD  read HW code            -> 4 bytes, starts 12 09 (MT6835)
  0xD8  read target config      -> 6 bytes
  0xD1  read32  [4-byte addr][4-byte count] -> status16, data, status16
  0xD4  write32 [4-byte addr][4-byte count] -> status16, (value echo)*, status16
  0xE2  SEND_AUTH [4-byte len] + payload(len, 2-byte XOR checksum) -> crc16, status16
  0xD7  SEND_DA   [4-byte addr][4-byte len][4-byte siglen] + payload -> crc16, status16
  0xD5  JUMP_DA   [4-byte addr] -> status16 (0 = start)

The DA upload payload is XOR-16 checksummed in 16-bit little-endian words,
padded with a zero byte when the file length is odd.
"""

import struct
import threading
import time

import serial

from .constants import (
    DA1_ADDR,
    DA1_SIGLEN,
    PIDS_DA,
    PID_BROM,
    PID_PRELOADER,
    USBDL_ADDR,
    USBDL_DISABLED,
    USBDL_ENABLE,
    VID_MTK,
    WDT_BASE,
    WDT_INTERVAL,
    WDT_LATCH,
    WDT_MODE,
    WDT_NR2,
    WDT_RESET,
)
from .logger import log, vlog
from .ports import find_device, wait_device, wait_device_gone

# ---------------------------------------------------------------------------
# serial open / close (threaded so a wedged CDC endpoint cannot hang the tool)
# ---------------------------------------------------------------------------
LAST_OPEN_ERR = None
_OPEN_GUARD = threading.Lock()
_OPEN_BOX = None


def last_open_error():
    return LAST_OPEN_ERR


def open_serial_fast(port, timeout=0.6):
    """Open ``port`` at 115200 8N1 in a worker thread.

    Windows CDC opens can block for seconds on a device that is disappearing
    (BROM -> DA handover).  Running the open in a daemon thread lets the
    caller time out and move on.  Returns a ``serial.Serial`` or ``None``.
    """
    global LAST_OPEN_ERR, _OPEN_BOX
    with _OPEN_GUARD:
        box = _OPEN_BOX
        if box is not None and box.get("port") != port:
            box = None
        if box is None:
            box = {
                "done": threading.Event(),
                "cancel": False,
                "lock": threading.Lock(),
                "err": None,
                "ser": None,
                "port": port,
            }
            _OPEN_BOX = box

            def worker():
                global _OPEN_BOX
                try:
                    s = serial.Serial(
                        port,
                        115200,
                        timeout=0.02,
                        write_timeout=1.0,
                        xonxoff=False,
                        rtscts=False,
                        dsrdtr=False,
                    )
                except Exception as exc:  # noqa: BLE001 - reported to caller
                    box["err"] = exc
                    box["done"].set()
                    with _OPEN_GUARD:
                        if _OPEN_BOX is box:
                            _OPEN_BOX = None
                    return
                with box["lock"]:
                    if box["cancel"]:
                        try:
                            s.close()
                        except Exception:
                            pass
                    else:
                        box["ser"] = s
                box["done"].set()
                with _OPEN_GUARD:
                    if _OPEN_BOX is box:
                        _OPEN_BOX = None

            threading.Thread(target=worker, daemon=True).start()

    if not box["done"].wait(timeout):
        with box["lock"]:
            box["cancel"] = True
            s = box.get("ser")
            box["ser"] = None
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
        LAST_OPEN_ERR = f"timeout after {timeout:.2f}s"
        return None
    with box["lock"]:
        s = box.get("ser")
        box["ser"] = None
    if s is None:
        err = box.get("err")
        LAST_OPEN_ERR = f"{type(err).__name__}: {err}" if err else "open failed"
        return None
    LAST_OPEN_ERR = None
    return s


def safe_close(ser):
    """Close without letting a wedged CDC close hang the caller (max 1 s)."""
    if ser is None:
        return

    def worker():
        try:
            ser.cancel_read()
        except Exception:
            pass
        try:
            ser.cancel_write()
        except Exception:
            pass
        try:
            ser.close()
        except Exception:
            pass

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(1.0)


# ---------------------------------------------------------------------------
# primitive reads / handshake
# ---------------------------------------------------------------------------
def rx(ser, n, timeout=0.5):
    ser.timeout = timeout
    out = b""
    while len(out) < n:
        c = ser.read(n - len(out))
        if not c:
            break
        out += c
    return out


def handshake(ser, label="", max_rounds=8):
    """mtkclient-style 4-byte serial handshake (accepts echo or bitwise NOT)."""
    start = b"\xa0\x0a\x50\x05"
    try:
        for rnd in range(max_rounds):
            ser.timeout = 0.02
            ser.reset_input_buffer()
            i = 0
            deadline = time.monotonic() + 0.4
            trace = []
            while i < 4 and time.monotonic() < deadline:
                ser.write(bytes([start[i]]))
                v = ser.read(1)
                trace.append(v.hex() if v else ".")
                if len(v) == 1 and (v[0] == ((~start[i]) & 0xFF) or v[0] == start[i]):
                    i += 1
                    deadline = time.monotonic() + 0.4
                else:
                    i = 0
            vlog(f"[{label}] handshake round {rnd}: i={i} trace={' '.join(trace[-8:])}")
            if i == 4:
                return True
            time.sleep(0.05)
    except Exception as exc:  # noqa: BLE001 - port may vanish mid-handshake
        vlog(f"[{label}] handshake exception: {type(exc).__name__}: {exc}")
        return False
    return False


def rword(ser, count=1, timeout=0.5):
    d = rx(ser, 2 * count, timeout)
    if len(d) != 2 * count:
        return None
    vals = struct.unpack(">" + "H" * count, d)
    return vals[0] if count == 1 else vals


def echo_cmd(ser, data, timeout=0.5):
    """Write a command byte/word and require the exact echo back."""
    if isinstance(data, int):
        data = struct.pack(">I", data)
    ser.reset_input_buffer()
    ser.write(data)
    return rx(ser, len(data), timeout) == data


def get_hw(ser):
    """0xFD: read the 4-byte BROM/preloader HW code (MT6835 = 12 09 00 00)."""
    if not echo_cmd(ser, b"\xfd"):
        return None
    return rx(ser, 4, 0.5)


def get_target_config(ser):
    """0xD8: read the 6-byte target configuration blob."""
    if not echo_cmd(ser, b"\xd8"):
        return None
    return rx(ser, 6, 0.5)


# ---------------------------------------------------------------------------
# 32-bit memory access (used for the preloader USBDL flag + WDT sequence)
# ---------------------------------------------------------------------------
def read32(ser, addr, dwords=1):
    """0xD1 read.  Returns ``(values_or_None, status2)`` or a tuple of errors."""
    if not echo_cmd(ser, b"\xd1"):
        return ("noecho",)
    if not echo_cmd(ser, struct.pack(">I", addr)):
        return ("noaddr",)
    if not echo_cmd(ser, struct.pack(">I", dwords)):
        return ("nocnt",)
    st = rword(ser)
    if st is None or st > 0xFF:
        return ("st", hex(st) if st is not None else None)
    data = rx(ser, 4 * dwords, 0.5)
    st2 = rword(ser)
    vals = struct.unpack(">" + "I" * dwords, data) if len(data) == 4 * dwords else None
    return (vals, hex(st2) if st2 is not None else None)


def write32(ser, addr, values):
    """0xD4 write.  Returns ``(status, ...)``; ``("st2", "0x0")`` means OK."""
    if isinstance(values, int):
        values = [values]
    if not echo_cmd(ser, b"\xd4"):
        return ("noecho",)
    if not echo_cmd(ser, struct.pack(">I", addr)):
        return ("noaddr",)
    if not echo_cmd(ser, struct.pack(">I", len(values))):
        return ("nocnt",)
    st = rword(ser)
    if st is None or st > 0xFF:
        return ("st", hex(st) if st is not None else None)
    for v in values:
        p = struct.pack(">I", v)
        ser.write(p)
        if rx(ser, 4, 0.5) != p:
            return ("val_echo_fail",)
    st2 = rword(ser)
    return ("st2", hex(st2) if st2 is not None else None)


def _read32_value(ser, addr):
    res = read32(ser, addr)
    if res and isinstance(res[0], tuple) and len(res[0]) == 1:
        return res[0][0]
    return None


def xor16(data):
    """XOR of 16-bit little-endian words; returns (checksum, padded_data)."""
    if len(data) % 2:
        data += b"\x00"
    chk = 0
    for i in range(0, len(data), 2):
        chk ^= struct.unpack("<H", data[i:i + 2])[0]
    return chk & 0xFFFF, data


# ---------------------------------------------------------------------------
# BROM upload commands
# ---------------------------------------------------------------------------
def send_auth(ser, path):
    """0xE2 SEND_AUTH: upload the SLA auth blob (v5_auth for KL8)."""
    with open(path, "rb") as fh:
        auth = fh.read()
    if len(auth) % 2:
        auth += b"\x00"
    log(f"SEND_AUTH file={path} len={len(auth):#x}")
    if not echo_cmd(ser, b"\xe2"):
        log("  SEND_AUTH: no cmd echo")
        return False
    ser.write(struct.pack(">I", len(auth)))
    rlen_b = rx(ser, 4, 0.5)
    vlog(f"  len sent -> echoed {rlen_b.hex()}")
    if len(rlen_b) != 4 or int.from_bytes(rlen_b, "big") != len(auth):
        log("  SEND_AUTH: length echo mismatch")
        return False
    st_b = rx(ser, 2, 0.5)
    status = int.from_bytes(st_b, "big") if len(st_b) == 2 else None
    vlog(f"  header status={status if status is None else hex(status)}")
    if status is None or status > 0xFF:
        return False
    chk, payload = xor16(auth)
    for pos in range(0, len(payload), 0x400):
        ser.write(payload[pos:pos + 0x400])
        time.sleep(0.001)
    ser.flush()
    resp = rx(ser, 4, 1.5)
    vlog(f"  upload resp={resp.hex()} (host xor16={chk:#06x})")
    if len(resp) == 4:
        crc, st2 = struct.unpack(">HH", resp)
        vlog(f"  dev crc={crc:#06x} status2={st2:#06x}")
        return st2 <= 0xFF
    return False


def send_da(ser, path, addr=DA1_ADDR, siglen=DA1_SIGLEN):
    """0xD7 SEND_DA: upload DA1 to ``addr`` (signature bytes at the end)."""
    with open(path, "rb") as fh:
        da = fh.read()
    log(f"SEND_DA file={path} len={len(da):#x} addr={addr:#x} siglen={siglen:#x}")
    if not echo_cmd(ser, b"\xd7"):
        log("  SEND_DA: no cmd echo")
        return False
    for val in (addr, len(da), siglen):
        if not echo_cmd(ser, struct.pack(">I", val)):
            log(f"  SEND_DA: header echo fail at {val:#x}")
            return False
    st_b = rx(ser, 2, 0.5)
    status = int.from_bytes(st_b, "big") if len(st_b) == 2 else None
    vlog(f"  header status={status if status is None else hex(status)}")
    if status is None or status > 0xFF:
        return False
    chk, payload = xor16(da)
    for pos in range(0, len(payload), 0x400):
        ser.write(payload[pos:pos + 0x400])
        time.sleep(0.001)
    ser.flush()
    resp = rx(ser, 4, 2.0)
    vlog(f"  upload resp={resp.hex()} (host xor16={chk:#06x})")
    if len(resp) == 4:
        crc, st2 = struct.unpack(">HH", resp)
        vlog(f"  dev crc={crc:#06x} status2={st2:#06x}")
        return st2 <= 0xFF
    return False


def jump_da(ser, addr=DA1_ADDR):
    """0xD5 JUMP_DA: expects echo, 4-byte addr echo, 2-byte status 0."""
    log(f"JUMP_DA addr={addr:#x}")
    if not echo_cmd(ser, b"\xd5"):
        log("  JUMP_DA: no cmd echo")
        return False
    a = struct.pack(">I", addr)
    ser.write(a)
    got = rx(ser, 4, 0.5)
    vlog(f"  addr echo={got.hex()}")
    if got != a:
        log("  JUMP_DA: addr echo mismatch")
        return False
    st_b = rx(ser, 2, 1.0)
    st = int.from_bytes(st_b, "big") if len(st_b) == 2 else None
    vlog(f"  JUMP_DA status={st if st is None else hex(st)}")
    if st != 0:
        return False
    time.sleep(0.1)
    log("  JUMP_DA OK, DA should be running")
    return True


# ---------------------------------------------------------------------------
# preloader -> BROM (the "recovery" boot path)
# ---------------------------------------------------------------------------
def open_preloader(timeout=None):
    """Wait for 0E8D:2000, open it and complete the handshake."""
    start = time.monotonic()
    last_log = 0.0
    while True:
        if timeout is not None and time.monotonic() - start > timeout:
            log(f"open_preloader: timed out after {timeout:.0f}s (last open error: {LAST_OPEN_ERR})")
            return None
        dev = find_device(PID_PRELOADER)
        if dev is None:
            time.sleep(0.01)
            continue
        ser = open_serial_fast(dev, 0.4)
        if ser is None:
            now = time.monotonic()
            if now - last_log >= 1.0:
                log(f"preloader {dev} open failed: {LAST_OPEN_ERR}")
                last_log = now
            time.sleep(0.05)
            continue
        log(f"preloader port {dev}")
        if handshake(ser, "preloader"):
            ser.timeout = 0.5
            return ser
        log("preloader handshake failed; rewaiting")
        safe_close(ser)
        time.sleep(0.05)


def preloader_to_brom(timeout=90.0):
    """Force the preloader into BROM via the watchdog reset sequence.

    Sequence (mirrors what SP Flash Tool / mtkclient do):
      1. read/write 0x1001A080 until it settles on 0x444CFFFC (UDL disabled,
         timeout max), then write 0x444CFFFD (UDL enabled).
      2. program WDT mode/interval, set NR2 bit 0x2000, latch then arm.
      3. SWRST 0x1209 -> chip resets, enumerates as BROM 0E8D:0003.
    """
    ser = open_preloader(timeout=timeout)
    if ser is None:
        return False
    try:
        ser.timeout = 0.5
        hw = get_hw(ser)
        log("preloader HW_CODE: " + (hw.hex() if hw else "None"))
        if not hw or hw[:2] != b"\x12\x09":
            log("unexpected preloader hw code")
            return False

        flag = read32(ser, USBDL_ADDR)
        log(f"USBDL flag initial: {flag}")

        def flag_val(f):
            if f and isinstance(f[0], tuple) and len(f[0]) == 1:
                return f[0][0]
            return None

        # The preloader boot code writes 0x444CFFFC itself; an early write is
        # overwritten, so poll until it settles before flipping to 0x444CFFFD.
        t0 = time.monotonic()
        last_flag = flag
        while time.monotonic() - t0 < 2.5 and flag_val(flag) not in (USBDL_DISABLED, USBDL_ENABLE):
            time.sleep(0.03)
            flag = read32(ser, USBDL_ADDR)
            if flag != last_flag:
                log(f"USBDL flag now (+{time.monotonic() - t0:.2f}s): {flag}")
                last_flag = flag
        log(f"USBDL flag settled (+{time.monotonic() - t0:.2f}s): {flag}")
        if flag_val(flag) != USBDL_ENABLE:
            log(f"setting flag: {write32(ser, USBDL_ADDR, USBDL_ENABLE)}")
            time.sleep(0.02)
            log(f"flag readback: {read32(ser, USBDL_ADDR)}")
            time.sleep(0.02)

        log(f"WDT mode: {read32(ser, WDT_MODE)} 024: {read32(ser, WDT_NR2)}")
        log(f"WDT step1: {write32(ser, WDT_MODE, 0x230001FF)}")
        time.sleep(0.05)
        log(f"WDT mode rb: {read32(ser, WDT_MODE)}")
        log(f"WDT step2: {write32(ser, WDT_INTERVAL, 0x1971)}")
        time.sleep(0.05)
        curval = _read32_value(ser, WDT_MODE) or 0
        newmode = ((curval & ~0x58) | 0x22000004) & 0xFFFFFFFF
        log(f"WDT step3: {curval:#x} -> {newmode:#x}: {write32(ser, WDT_MODE, newmode)}")
        time.sleep(0.02)
        n2v = _read32_value(ser, WDT_NR2) or 0
        newnr2 = (n2v | 0x2000) & 0xFFFFFFFF
        log(f"WDT step4: {n2v:#x} -> {newnr2:#x}: {write32(ser, WDT_NR2, newnr2)}")
        time.sleep(0.02)
        try:
            log(f"WDT step5: {write32(ser, WDT_LATCH, 0x95000000)}")
            log(f"WDT step5 rb: {read32(ser, WDT_LATCH)}")
            log(f"WDT step6: {write32(ser, WDT_LATCH, 0x90000000)}")
        except Exception as exc:  # noqa: BLE001 - latch writes may drop the port
            log(f"WDT latch err: {exc}")
        try:
            log(f"WDT step7 SWRST 0x1209: {write32(ser, WDT_RESET, 0x1209)}")
        except Exception as exc:  # noqa: BLE001 - expected on reset
            log(f"SWRST write exception: {exc}")
    finally:
        safe_close(ser)
    log("reset issued; waiting for BROM PID_0003")
    wait_device_gone(PID_PRELOADER, 1.0)
    return True


def open_brom():
    """Open 0E8D:0003 and get into command mode.

    Tries a fresh handshake first (BROM right after WDT reset); if that fails
    the port may already be in command mode, so probe raw 0xFD.
    """
    dev = wait_device(PID_BROM, 15.0)
    if dev is None:
        log("BROM port not found")
        return None
    log(f"BROM port {dev}")
    t0 = time.monotonic()
    while time.monotonic() - t0 < 8.0:
        ser = open_serial_fast(dev, 0.6)
        if ser is None:
            log("BROM open slow; retry")
            time.sleep(0.02)
            continue
        # Fresh BROM after WDT reset: handshake first (do not poke cmd bytes yet).
        if handshake(ser, "brom", max_rounds=4):
            ser.timeout = 0.5
            return ser
        # Fallback: port may already be sitting in command mode.
        try:
            ser.timeout = 0.3
            ser.reset_input_buffer()
            ser.write(b"\xfd")
            got = ser.read(1)
            hw = ser.read(4) if got == b"\xfd" else b""
            if hw == b"\x12\x09\x00\x00":
                log("BROM already in command mode")
                ser.timeout = 0.5
                return ser
        except Exception:
            pass
        safe_close(ser)
        time.sleep(0.02)
    log("BROM handshake failed")
    return None


def probe_brom_alive(dev, timeout=0.5):
    """Return True if ``dev`` speaks BROM command mode (non-destructive)."""
    if not dev:
        return False
    ser = open_serial_fast(dev, timeout)
    if ser is None:
        return False
    try:
        ser.timeout = 0.4
        # Fast path: already in command mode.
        if echo_cmd(ser, b"\xfd", 0.4):
            hw = rx(ser, 4, 0.4)
            vlog(f"probe BROM {dev} raw 0xFD -> {hw.hex()}")
            if hw[:2] == b"\x12\x09":
                return True
        if not handshake(ser, "probe-brom", max_rounds=4):
            return False
        if not echo_cmd(ser, b"\xfd", 0.4):
            vlog(f"probe BROM {dev} handshake ok, 0xFD no echo")
            return False
        hw = rx(ser, 4, 0.4)
        vlog(f"probe BROM {dev} handshake+0xFD -> {hw.hex()}")
        return hw[:2] == b"\x12\x09"
    except Exception as exc:  # noqa: BLE001 - probe is best-effort
        vlog(f"probe BROM {dev} failed: {type(exc).__name__}: {exc}")
        return False
    finally:
        safe_close(ser)


def wait_any_brom(wait_s):
    """Wait for preloader (converted to BROM) or a live BROM, return handle."""
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < wait_s:
        dev_b = find_device(PID_BROM)
        dev_p = find_device(PID_PRELOADER)
        state = (dev_b, dev_p)
        if state != last:
            log(f"ports: preloader={dev_p} brom={dev_b}")
            last = state
        if dev_p is not None:
            if preloader_to_brom(timeout=min(8.0, wait_s)):
                ser = open_brom()
                if ser is not None:
                    return ser
            time.sleep(0.05)
            continue
        if dev_b is not None and probe_brom_alive(dev_b):
            ser = open_brom()
            if ser is not None:
                return ser
            time.sleep(0.05)
            continue
        time.sleep(0.02)
    log("timed out waiting for preloader/BROM")
    return None


def find_da_port():
    """First non-Bluetooth serial port with an MTK DA PID (0x2001/0x0003)."""
    for pid in PIDS_DA:
        # 0x0003 is also BROM, so only accept it once the caller confirmed DA.
        pass
    for pid in (0x2001,):
        dev = find_device(pid, VID_MTK)
        if dev:
            return dev
    return None


def wait_da_port(timeout=15.0, exclude=None):
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        dev = find_da_port()
        if dev and dev != exclude:
            return dev
        if dev:
            last = dev
        time.sleep(0.1)
    return last
