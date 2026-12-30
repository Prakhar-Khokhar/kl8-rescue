"""Serial port discovery / classification for MediaTek USB VCOM endpoints."""

import time

import serial.tools.list_ports as _list_ports

from .constants import PID_BROM, PID_DA, PID_PRELOADER, VID_MTK

KIND_PRELOADER = "preloader (0E8D:2000)"
KIND_BROM = "BROM (0E8D:0003)"
KIND_DA1 = "DA1 VCOM (0E8D:2001)"
KIND_DA2 = "DA2/BROM (0E8D:0003)"

# PIDs that can host a running DA XML session (DA1 sends CMD:START then serves
# BOOT-TO; DA2 is the exploit target).  0x0003 is ambiguous with BROM: never
# write XML at a port you have not confirmed came out of DA.
PIDS_DA_ENDPOINT = (PID_DA, PID_BROM)
PIDS_ANY_MTK = (PID_PRELOADER, PID_BROM, PID_DA)


def classify(vid, pid):
    if vid == VID_MTK and pid == PID_PRELOADER:
        return KIND_PRELOADER
    if vid == VID_MTK and pid == PID_DA:
        return KIND_DA1
    if vid == VID_MTK and pid == PID_BROM:
        return KIND_DA2
    return "other"


def scan():
    """Return a list of dicts for every serial port on the system."""
    out = []
    for p in sorted(_list_ports.comports(), key=lambda x: str(x.device)):
        out.append(
            {
                "device": p.device,
                "vid": p.vid,
                "pid": p.pid,
                "description": p.description or "",
                "hwid": p.hwid or "",
                "kind": classify(p.vid, p.pid),
            }
        )
    return out


def mtk_scan():
    return [p for p in scan() if p["vid"] == VID_MTK and p["pid"] in PIDS_ANY_MTK]


def find_device(pid, vid=VID_MTK):
    for p in _list_ports.comports():
        try:
            if p.vid == vid and p.pid == pid:
                return p.device
        except Exception:
            continue
    return None


def wait_device(pid, timeout, interval=0.02):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        dev = find_device(pid)
        if dev:
            return dev
        time.sleep(interval)
    return None


def wait_device_gone(pid, timeout, interval=0.02):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if find_device(pid) is None:
            return True
        time.sleep(interval)
    return False


def find_da_endpoint():
    """Best-effort DA endpoint detection for attach/diagnostics (0E8D:2001)."""
    dev = find_device(PID_DA)
    if dev:
        return dev
    return None
