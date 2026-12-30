"""MediaTek DA (Download Agent) XML protocol driver.

Wire format (little-endian):

    struct Header { u32 magic = 0xFEEEEEEF; u32 dtype; u32 length; }
    dtype 1 = flow/XML/data frame, payload follows
    dtype 2 = log message: u32 priority + text

The DA speaks a request/response XML dialect ("CMD:START", "CMD:END",
"CMD:DOWNLOAD-FILE", "CMD:UPLOAD-FILE", "CMD:FILE-SYS-OPERATION",
"CMD:PROGRESS-REPORT", ...).  The same driver is used for DA1 (after JUMP_DA)
and for the stock DA2 that runs after BOOT-TO.

Environment overrides kept for protocol experiments (defaults are the values
that worked on the KL8):
    KL8_ACK_STYLE     mtk | penumbra | hex1
    KL8_CHUNK_MODE    framed | raw
    KL8_CHUNK_SIZE    hex/dec cap for upload chunk size (0 = packet length)
    KL8_WRITE_TIMEOUT seconds for serial write timeout (default 60)
    KL8_WRITE_GAP_MS  inter-write gap
    KL8_WRITE_PIECE   split every write into N-byte pieces
    KL8_DELAY_MS      extra delay after each upload chunk
"""

import os
import struct
import time

import serial

from .constants import (
    DA2_ADDR,
    DA2_SIGLEN,
    XML_HWINFO_MEM,
    XML_MEM_LEN,
    XML_PT_MEM,
)
from .logger import log, vlog

MAGIC = 0xFEEEEEEF


# ---------------------------------------------------------------------------
# XML field helper
# ---------------------------------------------------------------------------
def get_field(data, name):
    """Extract the text of the first ``<name>...</name>`` element."""
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", errors="replace")
    s = f"<{name}>"
    e = f"</{name}>"
    a = data.find(s)
    if a == -1:
        return ""
    b = data.find(e, a + len(s))
    if b == -1:
        return ""
    return data[a + len(s):b]


# ---------------------------------------------------------------------------
# Da driver
# ---------------------------------------------------------------------------
class Da:
    def __init__(self, port):
        write_timeout = float(os.environ.get("KL8_WRITE_TIMEOUT", "60"))
        self.ser = serial.Serial(
            port,
            115200,
            timeout=0.05,
            write_timeout=write_timeout,
            xonxoff=False,
            rtscts=False,
            dsrdtr=False,
        )
        self.ser.dtr = False
        self.ser.rts = False

    @classmethod
    def wrap(cls, ser):
        """Wrap an already-open serial handle (used right after JUMP_DA)."""
        self = cls.__new__(cls)
        self.ser = ser
        return self

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass

    # -- raw framing -------------------------------------------------------
    def _read_exact(self, n, timeout=10.0):
        out = bytearray()
        deadline = time.monotonic() + timeout
        while len(out) < n and time.monotonic() < deadline:
            c = self.ser.read(n - len(out))
            if c:
                out += c
            else:
                time.sleep(0.005)
        return bytes(out)

    def xwrite(self, data):
        if not data:
            return
        gap = float(os.environ.get("KL8_WRITE_GAP_MS", "0")) / 1000.0
        piece = int(os.environ.get("KL8_WRITE_PIECE", "0"), 0)
        if not piece or piece >= len(data):
            self.ser.write(data)
            self.ser.flush()
            if gap:
                time.sleep(gap)
            return
        for i in range(0, len(data), piece):
            self.ser.write(data[i:i + piece])
            self.ser.flush()
            if gap:
                time.sleep(gap)

    def xsend(self, data, dtype=1):
        if isinstance(data, str):
            data = data.encode() + b"\x00"
        hdr = struct.pack("<III", MAGIC, dtype, len(data))
        if os.environ.get("KL8_TWO_WRITE", "1") == "1":
            self.xwrite(hdr)
            self.xwrite(data)
        else:
            self.xwrite(hdr + data)

    def xsend_int(self, val):
        self.xsend(struct.pack("<I", val), 1)

    def ack(self):
        if os.environ.get("KL8_ACK_STYLE") in ("penumbra", "hex1"):
            self.xsend(b"OK\x00")
        else:
            self.xsend("OK\x00")

    def ack_value(self, length):
        style = os.environ.get("KL8_ACK_STYLE", "mtk")
        if style == "penumbra":
            self.xsend(f"OK@{length}\x00".encode())
        elif style == "hex1":
            self.xsend(f"OK@{hex(length)}\x00".encode())
        else:
            self.xsend(f"OK@{hex(length)}\x00")

    def xread(self):
        """Read one frame header.  dtype 2 (log) frames are consumed here."""
        while True:
            hdr = self._read_exact(12, timeout=15.0)
            if len(hdr) != 12:
                log("xread: short hdr " + hdr.hex())
                return -1, -1
            magic, dtype, length = struct.unpack("<III", hdr)
            if magic != MAGIC:
                log(f"xread: bad magic {magic:#x} hdr={hdr.hex()}")
                return -1, -1
            if dtype == 2:
                pri = self._read_exact(4, 2.0)
                priority = struct.unpack("<I", pri)[0] if len(pri) == 4 else -1
                n = length - 4
                body = self._read_exact(n, 5.0) if n > 0 else b""
                msg = body.rstrip(b"\x00").decode("utf-8", errors="replace")
                vlog(f"  [MSG {priority}] {msg!r}")
                continue
            if dtype == 1:
                vlog(f"  [FLOW] hdr len={length}")
                return dtype, length
            vlog(f"  [dtype {dtype} len={length}] skip")
            if length > 0:
                self._read_exact(length, 2.0)

    def get_response(self, raw=False):
        dtype, length = self.xread()
        if dtype == 1:
            data = self._read_exact(length, 5.0) if length > 0 else b""
            if raw:
                return data
            txt = data.rstrip(b"\x00").decode("utf-8", errors="replace")
            vlog(f"  RESP {txt!r}")
            return txt
        return ""

    def get_response_data(self):
        dtype, length = self.xread()
        if dtype == -1 or dtype != 1:
            return b""
        data = self._read_exact(length, 5.0)
        return data if len(data) == length else b""

    def get_command_result(self):
        """Read the next flow frame and dispatch on its <command> tag."""
        data = self.get_response()
        cmd = get_field(data, "command")
        result = ""
        if cmd == "" and "OK@" in data:
            # Raw upload reply from DA: "OK@<hex length>" -> stream data.
            length = int(data.split("@")[1][2:], 16)
            self.ack()
            sresp = self.get_response()
            if "OK" in sresp:
                self.ack()
                buf = bytearray()
                left = length
                while left > 0:
                    tmp = self.get_response_data()
                    left -= len(tmp)
                    buf.extend(tmp)
                self.ack()
                return cmd, bytes(buf)
        if cmd == "CMD:PROGRESS-REPORT":
            self.ack()
            data = ""
            while data != "OK!EOT":
                data = self.get_response()
                self.ack()
            data = self.get_response()
            cmd = get_field(data, "command")
        if cmd == "CMD:START":
            self.ack()
            return cmd, "START"
        if cmd == "CMD:DOWNLOAD-FILE":
            checksum = get_field(data, "checksum")
            info = get_field(data, "info")
            source = get_field(data, "source_file")
            pkt_len = int(get_field(data, "packet_length") or "0", 16)
            self.ack()
            return cmd, (checksum, info, source, pkt_len)
        if cmd == "CMD:UPLOAD-FILE":
            self.ack()
            return cmd, (
                get_field(data, "checksum"),
                get_field(data, "info"),
                get_field(data, "target_file"),
                get_field(data, "packet_length"),
            )
        if cmd == "CMD:FILE-SYS-OPERATION":
            key = get_field(data, "key")
            path = get_field(data, "file_path")
            self.ack()
            return cmd, (key, path)
        if cmd == "CMD:END":
            result = get_field(data, "result")
            if "message" in data and result != "OK":
                return cmd, get_field(data, "message")
            return cmd, result
        return cmd, result

    # -- commands ----------------------------------------------------------
    def send_command(self, xml, label="", noack=False):
        """Send one XML command.  Returns True/False or the download tuple."""
        log(f">> {label or xml[:60]}")
        self.xsend(xml)
        result = self.get_response()
        vlog(f"   first result={result!r}")
        if result == "OK":
            if noack:
                return True
            cmd, res = self.get_command_result()
            vlog(f"   cmd={cmd!r} res={type(res).__name__}:{str(res)[:120]!r}")
            if cmd == "CMD:END":
                if res != "OK":
                    return False
                self.ack()
                cmd2, res2 = self.get_command_result()
                vlog(f"   after END: cmd={cmd2!r} res={str(res2)[:80]!r}")
                return True
            return res
        if result == "ERR!UNSUPPORTED":
            cmd, res = self.get_command_result()
            vlog(f"   unsupported: cmd={cmd!r} res={str(res)[:80]!r}")
            self.ack()
            cmd2, res2 = self.get_command_result()
            vlog(f"   after unsupported: cmd={cmd2!r} res={str(res2)[:80]!r}")
            return False
        if isinstance(result, str) and "ERR!" in result:
            return False
        return result

    def download(self, up, label=""):
        """DA->host transfer (GET-HW-INFO, READ-PARTITION-TABLE, READ-FLASH...)."""
        _checksum, info, _target_file, _pkt_len = up
        resp = self.get_response()
        if "OK@" not in resp:
            log(f"  download: no OK@len, got {str(resp)[:200]!r}")
            return None
        length = int(resp.split("@")[1][2:], 16)
        self.ack()
        sresp = self.get_response()
        if "OK" not in sresp:
            log(f"  download: no OK after len ack, got {str(sresp)[:200]!r}")
            return None
        self.ack()
        data = bytearray()
        deadline = time.monotonic() + 30.0
        while len(data) < length and time.monotonic() < deadline:
            tmp = self.get_response_data()
            if not tmp:
                log(f"  download: short read at {len(data):#x}/{length:#x}")
                break
            data.extend(tmp)
        self.ack()
        log(f"  download: {label or info} got {len(data):#x}/{length:#x} bytes")
        if len(data) < length:
            return None
        return bytes(data)

    def upload(self, dwn, data, label="upload", raw=False, chunk_cap=None):
        """Host->DA transfer (DA1 boot, DA2 BOOT-TO, WRITE-FLASH chunks...)."""
        _checksum, info, source, pkt_len = dwn
        if ":" in source:
            length = int(source.split(":")[2][2:], 16)
        else:
            length = len(data)
        log(f"  {label}: info={info} source={source} length={length:#x} pkt={pkt_len:#x}")
        self.ack_value(length)
        resp = self.get_response()
        if resp != "OK":
            log(f"  upload: no OK after len, got {resp!r}")
            return False
        d0 = float(os.environ.get("KL8_DELAY_MS", "0")) / 1000.0
        if d0:
            time.sleep(d0)
        delay = d0
        mode = os.environ.get("KL8_CHUNK_MODE", "framed")
        if chunk_cap is not None:
            cap = int(chunk_cap)
        else:
            cap = int(os.environ.get("KL8_CHUNK_SIZE", "0"), 0)
        chunk_len = min(pkt_len, cap) if cap else pkt_len
        if chunk_len <= 0:
            log(f"  upload: bad chunk length pkt={pkt_len:#x} cap={cap:#x}")
            return False
        pos = 0
        total = length
        n = 0
        next_log = 0x10000
        while total > 0:
            self.ack_value(0)
            resp = self.get_response()
            if "OK" not in resp:
                log(f"  upload: no OK at pos {pos:#x}: {resp[:200]!r}")
                return False
            if delay:
                time.sleep(delay)
            chunk = data[pos:pos + chunk_len]
            if len(chunk) < chunk_len:
                # Last chunk of a padded stream; caller normally pads to pkt_len.
                pass
            if mode == "raw":
                self.ser.write(chunk)
                self.ser.flush()
            else:
                self.xsend(chunk)
            resp = self.get_response()
            if "OK" not in resp:
                log(f"  upload: no OK after chunk pos {pos:#x}: {resp[:200]!r}")
                return False
            pos += len(chunk)
            total -= len(chunk)
            n += 1
            if pos >= next_log:
                vlog(f"  upload: {pos:#x}/{length:#x}")
                next_log += 0x10000
            if delay:
                time.sleep(delay)
            if not chunk:
                log("  upload: zero-length chunk, aborting")
                return False
        log(f"  upload: sent {pos:#x} bytes in {n} chunks mode={mode} chunk={chunk_len:#x} delay={delay * 1000:.0f}ms")
        if raw:
            self.ack()
        cmd, res = self.get_command_result()
        log(f"  upload end: cmd={cmd!r} res={str(res)[:120]!r}")
        self.ack()
        if cmd == "CMD:END" and res == "OK":
            cmd2, res2 = self.get_command_result()
            vlog(f"  upload after: cmd={cmd2!r} res={str(res2)[:80]!r}")
            return cmd2 == "CMD:START"
        return False


# ---------------------------------------------------------------------------
# XML command builders
# ---------------------------------------------------------------------------
def xml_runtime_param():
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.1</version>'
        '<command>CMD:SET-RUNTIME-PARAMETER</command>'
        '<arg><checksum_level>NONE</checksum_level>'
        '<battery_exist>AUTO-DETECT</battery_exist>'
        '<da_log_level>INFO</da_log_level><log_channel>USB</log_channel>'
        '<system_os>LINUX</system_os></arg>'
        '<adv><initialize_dram>YES</initialize_dram></adv></da>'
    )


def xml_host_supported():
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:HOST-SUPPORTED-COMMANDS</command><arg>'
        '<host_capability>CMD:DOWNLOAD-FILE^1@CMD:FILE-SYS-OPERATION^1@'
        'CMD:PROGRESS-REPORT^1@CMD:UPLOAD-FILE^1@</host_capability></arg></da>'
    )


def xml_notify_init_hw():
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:NOTIFY-INIT-HW</command></da>'
    )


def xml_set_host_info(info=""):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:SET-HOST-INFO</command><arg>'
        f'<host_info>{info}</host_info></arg></da>'
    )


def xml_boot_to(addr=DA2_ADDR, length=1):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:BOOT-TO</command><arg>'
        f'<at_address>{hex(addr)}</at_address>'
        f'<jmp_address>{hex(addr)}</jmp_address>'
        f'<source_file>MEM://{hex(addr)}:{hex(length)}</source_file></arg></da>'
    )


def xml_get_hw_info(mem_offset=XML_HWINFO_MEM, length=XML_MEM_LEN):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:GET-HW-INFO</command><arg>'
        f'<target_file>MEM://{hex(mem_offset)}:{hex(length)}</target_file>'
        '</arg></da>'
    )


def xml_read_partition_table(host_mem_offset=XML_PT_MEM, length=XML_MEM_LEN):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:READ-PARTITION-TABLE</command><arg>'
        f'<target_file>MEM://{hex(host_mem_offset)}:{hex(length)}</target_file>'
        '</arg></da>'
    )


def xml_get_sys_property(key="DA.SLA", host_mem_offset=XML_HWINFO_MEM, length=XML_MEM_LEN):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:GET-SYS-PROPERTY</command><arg>'
        f'<key>{key}</key>'
        f'<target_file>MEM://{hex(host_mem_offset)}:{hex(length)}</target_file>'
        '</arg></da>'
    )


def xml_cmd_raw(command, inner=""):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        f'<command>{command}</command>{inner}</da>'
    )


def xml_write_flash(partition, offset, length, mem_tag=0x8000000):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:WRITE-FLASH</command><arg>'
        f'<partition>{partition}</partition>'
        f'<offset>{hex(offset)}</offset>'
        f'<source_file>MEM://{hex(mem_tag)}:{hex(length)}</source_file>'
        '</arg></da>'
    )


def xml_read_flash(partition, offset, length):
    return (
        '<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
        '<command>CMD:READ-FLASH</command><arg>'
        f'<partition>{partition}</partition>'
        f'<offset>{hex(offset)}</offset>'
        f'<length>{hex(length)}</length>'
        '<target_file>ROM_0</target_file>'
        '</arg></da>'
    )


# ---------------------------------------------------------------------------
# DA1 initialisation / DA2 boot
# ---------------------------------------------------------------------------
def da1_init(da, timeout=8.0):
    """Ack DA1's initial CMD:START and run the four setup commands."""
    log("== DA1 init: waiting for initial CMD:START")
    da.ser.timeout = 0.2
    deadline = time.monotonic() + timeout
    started = False
    while time.monotonic() < deadline and not started:
        dtype, length = da.xread()
        if dtype == 1:
            data = da._read_exact(length, 5.0) if length > 0 else b""
            txt = data.rstrip(b"\x00").decode("utf-8", errors="replace")
            vlog(f"  initial FLOW: {txt[:200]!r}")
            if "CMD:START" in txt:
                da.ack()
                log("  -> acked CMD:START")
                started = True
                break
        elif dtype == -1:
            break
    if not started:
        log("DA1 did not send CMD:START")
        return False
    for xml, label in (
        (xml_runtime_param(), "SET-RUNTIME-PARAMETER"),
        (xml_host_supported(), "HOST-SUPPORTED-COMMANDS"),
        (xml_notify_init_hw(), "NOTIFY-INIT-HW"),
        (xml_set_host_info(""), "SET-HOST-INFO"),
    ):
        da.send_command(xml, label)
    da.ser.timeout = 0.05
    return True


def boot_da2(da, da2_file, chunk=0x400):
    """BOOT-TO the stock DA2 at 0x40000000 and stream it in 0x400 chunks."""
    with open(da2_file, "rb") as fh:
        data = fh.read()
    if len(data) <= DA2_SIGLEN:
        log(f"DA2 file too short: {da2_file}")
        return False
    payload = data[:-DA2_SIGLEN]
    log(
        f"== BOOT-TO stock DA2: {da2_file} len={len(data):#x} "
        f"payload={len(payload):#x} addr={DA2_ADDR:#x}"
    )
    res = da.send_command(xml_boot_to(DA2_ADDR, len(payload)), "BOOT-TO 2nd-DA")
    log(f"  BOOT-TO first res: {type(res).__name__} {str(res)[:160]!r}")
    if not isinstance(res, tuple):
        log("  BOOT-TO did not return CMD:DOWNLOAD-FILE")
        return False
    ok = da.upload(res, payload, "2nd-DA", chunk_cap=chunk)
    log(f"  2nd-DA upload result: {ok} (DA2 initial CMD:START acked by upload)")
    return bool(ok)


def ack_initial_start(da, timeout=15.0):
    """Consume a pending DA2 CMD:START frame (after BOOT-TO or reconnect)."""
    log("== waiting for pending DA CMD:START to ack")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        dtype, length = da.xread()
        if dtype == 1:
            data = da._read_exact(length, 5.0) if length > 0 else b""
            txt = data.rstrip(b"\x00").decode("utf-8", errors="replace")
            vlog(f"  [FLOW] len={length} {txt[:200]!r}")
            if "CMD:START" in txt:
                da.ack()
                log("  -> acked CMD:START")
                return True
        elif dtype == -1:
            break
    log("no pending CMD:START seen")
    return False


# ---------------------------------------------------------------------------
# High-level DA2 requests
# ---------------------------------------------------------------------------
def da2_request(da, xml, label):
    """Send a DA2 command that replies with CMD:UPLOAD-FILE; return the data."""
    if not da.send_command(xml, label, noack=True):
        return None
    cmd, res = da.get_command_result()
    vlog(f"  {label}: cmd={cmd!r} res={type(res).__name__}:{str(res)[:160]!r}")
    if cmd == "CMD:UPLOAD-FILE" and isinstance(res, tuple):
        data = da.download(res, label)
        scmd, sres = da.get_command_result()
        vlog(f"  {label}: post-download cmd={scmd!r} res={str(sres)[:80]!r}")
        da.ack()
        if sres == "OK":
            tcmd, tres = da.get_command_result()
            vlog(f"  {label}: after END cmd={tcmd!r} res={str(tres)[:80]!r}")
        return data
    if cmd == "CMD:END":
        da.ack()
        tcmd, tres = da.get_command_result()
        vlog(f"  {label}: after END cmd={tcmd!r} res={str(tres)[:80]!r}")
        return None
    return None


def da2_generic(da, xml, label):
    """Send one DA2 command with no assumptions about its reply shape."""
    if not da.send_command(xml, label, noack=True):
        log(f"  {label}: not supported / rejected")
        return None
    cmd, res = da.get_command_result()
    log(f"  {label}: cmd={cmd!r} res={type(res).__name__}:{str(res)[:200]!r}")
    if cmd == "CMD:UPLOAD-FILE" and isinstance(res, tuple):
        data = da.download(res, label)
        scmd, sres = da.get_command_result()
        vlog(f"  {label}: post-download cmd={scmd!r} res={str(sres)[:80]!r}")
        da.ack()
        if sres == "OK":
            tcmd, tres = da.get_command_result()
            vlog(f"  {label}: after END cmd={tcmd!r} res={str(tres)[:80]!r}")
        if data is not None:
            preview = data[:600].decode("utf-8", errors="replace")
            vlog(f"  {label}: data preview: {preview!r}")
        return data
    if cmd == "CMD:END":
        log(f"  {label}: END result={str(res)[:200]!r}")
        da.ack()
        tcmd, tres = da.get_command_result()
        vlog(f"  {label}: after END cmd={tcmd!r} res={str(tres)[:80]!r}")
        return None
    log(f"  {label}: unhandled reply cmd={cmd!r} res={str(res)[:200]!r}")
    return None


def parse_partition_table(data):
    """Parse READ-PARTITION-TABLE XML into ``[(name, start, size), ...]``."""
    parts = []
    text = data.decode("utf-8", errors="replace") if isinstance(data, (bytes, bytearray)) else str(data)
    for item in text.split("<pt>"):
        name = get_field(item, "name")
        if not name:
            continue
        try:
            start = int(get_field(item, "start"), 16)
            size = int(get_field(item, "size"), 16)
        except ValueError:
            continue
        parts.append((name, start, size))
    return parts
