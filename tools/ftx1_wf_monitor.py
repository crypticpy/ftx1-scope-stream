#!/usr/bin/env python3
"""Host-side FTX-1 Path-A `CAT-2` (`SCI0`) `WF...;` stream parser & terminal monitor.

Zero external dependencies (uses POSIX `termios` + `select` on macOS/Linux for live
serial, or `--mock` for an offline self-test). Uses pure 6-bit printable ASCII bin
format (`0x3E..0x7D`, `'>'..'}'`) — 100% lossless ASCII & UTF-8 with zero `;` collisions.

Live FTX-1 Field USB-C port mapping:
  - CAT-1 (USB-C Enhanced, e.g. /dev/cu.usbserial-...0, SCI3, EX030105): normal CAT control
  - CAT-2 (USB-C Standard, e.g. /dev/cu.usbserial-...1, SCI0, EX030108): WF...; waterfall stream

Usage:
  python3 tools/ftx1_wf_monitor.py --mock
  python3 tools/ftx1_wf_monitor.py /dev/cu.usbserial-01D1389A1 --baud 115200 --rate 2

On open the port is locked (TIOCEXCL + flock) and DTR/RTS are deasserted, because Yaesu
USB CAT ports can map those lines to PTT / CW keying (`--keep-dtr-rts` opts out). Every
exit path sends `WF0;` (bounded wait), restores the saved termios settings and closes.

`--shared` skips the exclusive lock so other programs can open the same port. A serial
port is not a broadcast stream: each received byte goes to whichever program reads it
first, so concurrent readers split the data and both see torn WF frames and missing
CAT replies, and their commands can interleave. This monitor's exit `WF0;` also stops
the stream for everyone. For a second CAT program, prefer the radio's other USB CAT
port, which does not carry WF frames.
"""

import argparse
import errno
import fcntl
import os
import re
import select
import signal
import struct
import sys
import termios
import time

SPAN_KHZ = {
    0: 1, 1: 2, 2: 5, 3: 10, 4: 20,
    5: 50, 6: 100, 7: 200, 8: 500, 9: 1000,
}

CAT_MODE_NAME = {
    "1": "LSB", "2": "USB", "3": "CW-U", "4": "FM", "5": "AM",
    "6": "RTTY-L", "7": "CW-L", "8": "DATA-L", "9": "RTTY-U",
    "A": "DATA-FM", "B": "FM-N", "C": "DATA-U", "D": "AM-N",
    "E": "PSK", "F": "DATA-FM-N",
}
# Every char the MAIN patch can emit as the frame's mode byte: it indexes the first 24 bytes
# of the stock CAT mode table at 0xFFE80378 (b"12735D4B8CAF69E00HIJ0000"); '0' = no CAT mode.
WF_MODE_CHARS = frozenset("12735D4B8CAF69E0HIJ")

SPARK = " .:-=+*#%@"

# FTX-1 MAIN V01.13 CAT 2-char command names, read from the dispatcher's two tables
# (docs/CAT-FIRMWARE.md §1): primary 0xFFE80288, 106 entries (ends 0xFFE8035C,
# last entry DP); secondary 0xFFE8035C, 8 entries. The bytes after the secondary table
# (`A0 A1 A2 RL EX SW`) are not commands. Plus our own `WF`.
VALID_FTX1_CAT_PREFIXES = frozenset(
    p.encode("ascii")
    for p in (
        # primary @ 0xFFE80288 (106)
        "AB", "AC", "AG", "AI", "AM", "AO", "AS", "AV", "BA", "BC", "BD", "BI",
        "BM", "BP", "BS", "BU", "BY", "CF", "CH", "CN", "CO", "CS", "CT", "DA",
        "DG", "DN", "DT", "ED", "EK", "EM", "EN", "EU", "EX", "FA", "FB", "FN",
        "FR", "FS", "FT", "GT", "GP", "ID", "IF", "IS", "KM", "KP", "KR", "KS",
        "KY", "LK", "LM", "MA", "MB", "MC", "MD", "MG", "ML", "MR", "MS", "MT",
        "MW", "MX", "MZ", "NA", "NL", "OI", "OS", "PA", "PB", "PC", "PL", "PR",
        "PS", "QI", "QR", "QS", "RA", "RC", "RD", "RG", "RI", "RL", "RM", "RS",
        "RT", "RU", "SC", "SD", "SF", "SH", "SM", "SQ", "SS", "ST", "SV", "TS",
        "TX", "UP", "VD", "VG", "VM", "VS", "VX", "XT", "ZI", "DP",
        # secondary @ 0xFFE8035C (8)
        "SP", "EO", "FD", "KT", "PE", "ZZ", "VE", "JP",
        # Path-A scope stream control
        "WF",
    )
)
MAX_CAT_MSG_LEN = 128

WF_FRAME_LEN = 416
WF_BODY_MIN, WF_BODY_MAX = 0x3E, 0x7D  # bin alphabet '>'..'}'
# Fixed-width header: seq = 2 upper-hex, freq = 9 decimal, span = 1 index, mode = 1 table char.
_WF_HEADER_RE = re.compile(
    rb"WF([0-9A-F]{2})([0-9]{9})(["
    + re.escape("".join(f"{k:X}" for k in SPAN_KHZ).encode())
    + rb"])(["
    + re.escape("".join(sorted(WF_MODE_CHARS)).encode())
    + rb"])"
)

# Replies whose parameter field is free text: MT memory tag, KM keyer memory (`#`, `}`),
# EX menu text items (call signs, APRS status text). Everything else is numeric/status.
CAT_TEXT_PREFIXES = frozenset({b"MT", b"KM", b"EX"})
# The only parameterless replies the radio sends: the generic reject, and KM for an
# empty keyer memory (bench, DESK-CHECKS-2026-12-01 #9).
CAT_BARE_REPLIES = frozenset({b"?;", b"KM;"})
_CAT_PARAM_CHARS = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ +-.")
_CAT_TEXT_CHARS = frozenset(range(0x20, 0x7F)) - {ord(";")}
# Line noise stripped from the front of a fragment before it is classified.
_LEADING_NOISE = b"\r\n \x00"
# Bytes buffered without a ';' before trimming, and the suffix kept (>= one WF frame so a
# trailing frame is still recoverable). Fragments longer than _TAIL_KEEP are classified
# on their last _TAIL_KEEP bytes only, so results and counters do not depend on chunking.
_PENDING_LIMIT = 4096
_TAIL_KEEP = 512


class CatStreamDemux:
    """Demultiplexes interleaved normal ASCII CAT replies (`FA...;`) and
    416-byte pure-ASCII `WF<seq2><freq9><span1><mode1><400 chars in '>'..'}'>;` frames.

    The first `;`-terminated fragment is always discarded unless it is a complete,
    valid 416-byte `WF` frame: attaching to a live port almost always lands mid-frame.

    After that, a WF frame that loses its head or gets a byte corrupted into `;` leaves
    a fragment made only of body bytes ('>'..'}', mostly uppercase at the noise floor),
    which can start with a valid CAT prefix. Such fragments are rejected because every
    real parameterised reply carries at least one digit, space or sign, none of which
    occur in a WF body. The two parameterless replies (`?;`, `KM;`) are refused when they
    directly follow a malformed WF fragment, the one place a body tail is expected.
    """

    def __init__(self):
        self.buf = bytearray()
        self.dropped_malformed_wf = 0
        self.dropped_garbage = 0
        self._synced = False
        self._head_lost = False  # pending fragment was trimmed (see _PENDING_LIMIT)
        self._after_bad_wf = False  # previous fragment was a malformed WF frame

    def feed(self, chunk: bytes) -> tuple[list[dict], list[bytes]]:
        self.buf.extend(chunk)
        wf_frames: list[dict] = []
        cat_msgs: list[bytes] = []
        while True:
            semi = self.buf.find(b";")
            if semi == -1:
                if len(self.buf) > _PENDING_LIMIT:
                    del self.buf[:-_TAIL_KEEP]
                    self._head_lost = True
                break
            msg = bytes(self.buf[: semi + 1])
            del self.buf[: semi + 1]
            overlong = self._head_lost or len(msg) > _TAIL_KEEP
            self._head_lost = False
            self._classify(msg[-_TAIL_KEEP:] if overlong else msg, overlong, wf_frames, cat_msgs)
        return wf_frames, cat_msgs

    def _classify(self, msg: bytes, overlong: bool, wf_frames: list[dict], cat_msgs: list[bytes]) -> None:
        suspect = self._after_bad_wf
        self._after_bad_wf = False
        if overlong:
            # Only the suffix is known; keep a trailing WF frame, drop everything else.
            parsed = self._parse_wf(msg[-WF_FRAME_LEN:])
            self._synced = True
            self.dropped_garbage += 1
            if parsed is not None:
                wf_frames.append(parsed)
            return
        msg = msg.lstrip(_LEADING_NOISE)
        if len(msg) == WF_FRAME_LEN and msg.startswith(b"WF"):
            parsed = self._parse_wf(msg)
            self._synced = True
            if parsed is not None:
                wf_frames.append(parsed)
            else:
                self.dropped_malformed_wf += 1
                self._after_bad_wf = True
            return
        # Recover valid trailing 416-byte WF frame if preceded by startup/line garbage
        if len(msg) > WF_FRAME_LEN and msg[-WF_FRAME_LEN:-WF_FRAME_LEN + 2] == b"WF":
            parsed = self._parse_wf(msg[-WF_FRAME_LEN:])
            if parsed is not None:
                self._synced = True
                self.dropped_garbage += 1
                wf_frames.append(parsed)
                return
        # Until the first resync completes, discard the first non-WF delimiter fragment
        if not self._synced:
            self._synced = True
            self.dropped_garbage += 1
            return
        # Discard truncated mid-stream WF fragments (> 8 bytes starting with WF)
        if len(msg) > 8 and msg.startswith(b"WF"):
            self.dropped_malformed_wf += 1
            self._after_bad_wf = True
            return
        if not self._is_plausible_cat(msg, suspect=suspect):
            self.dropped_garbage += 1
            return
        cat_msgs.append(msg)

    @staticmethod
    def _is_plausible_cat(msg: bytes, *, suspect: bool = False) -> bool:
        """Check `msg` against the FTX-1 reply grammar: whitelisted 2-char prefix, then
        parameter chars from the numeric/status set (or printable text for MT/KM/EX), with
        at least one char a WF body can never contain."""
        if len(msg) < 2 or len(msg) > MAX_CAT_MSG_LEN:
            return False
        if msg in CAT_BARE_REPLIES:
            return not suspect
        if len(msg) < 4 or msg[:2] not in VALID_FTX1_CAT_PREFIXES:
            return False
        params = msg[2:-1]
        # WF CAT control replies are strictly `WF<0..9>;` (4 bytes)
        if msg[:2] == b"WF":
            return len(params) == 1 and 0x30 <= params[0] <= 0x39
        allowed = _CAT_TEXT_CHARS if msg[:2] in CAT_TEXT_PREFIXES else _CAT_PARAM_CHARS
        if any(b not in allowed for b in params):
            return False
        # A fragment made only of WF body bytes is a frame tail, not a reply.
        return not all(WF_BODY_MIN <= b <= WF_BODY_MAX for b in params)

    @staticmethod
    def _parse_wf(msg: bytes) -> dict | None:
        if len(msg) != WF_FRAME_LEN or msg[-1:] != b";":
            return None
        m = _WF_HEADER_RE.fullmatch(msg, 0, 15)
        if m is None:
            return None
        raw = msg[15:415]
        if any(b < WF_BODY_MIN or b > WF_BODY_MAX for b in raw):
            return None
        span_idx = int(m[3], 16)
        mode_char = m[4].decode("ascii")
        return {
            "seq": int(m[1], 16),
            "freq_hz": int(m[2]),
            "span_idx": span_idx,
            "span_khz": SPAN_KHZ[span_idx],
            "mode_char": mode_char,
            "mode": CAT_MODE_NAME.get(mode_char, mode_char),
            "bins": [b - WF_BODY_MIN for b in raw],  # 0..63
        }


def render_sparkline(bins: list[int], width: int = 60) -> str:
    step = len(bins) / width
    chars = []
    for col in range(width):
        lo = int(col * step)
        hi = max(lo + 1, int((col + 1) * step))
        peak = max(bins[lo:hi])
        idx = min(len(SPARK) - 1, (peak * len(SPARK)) // 64)
        chars.append(SPARK[idx])
    return "".join(chars)


def run_mock() -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from ftx1_scope_proto import encode_wf_cat_frame

    bins_a = bytes(max(60, min(255, 220 - int(110 * (1.0 / (1.0 + ((i - 200) / 18.0) ** 2))))) for i in range(400))
    f1 = encode_wf_cat_frame(0x0A, 14_074_000, 5, "2", bins_a)
    f2 = encode_wf_cat_frame(0x0B, 7_074_000, 6, "1", bins_a)

    # Pure UTF-8 check on valid protocol frames + CAT
    clean_stream = b"FA014074000;" + f1 + b"MT001WF_TEST;" + b"SM0042;" + f2 + b"WF2;" + b"?;"
    assert clean_stream.decode("utf-8").encode("utf-8") == clean_stream

    # Mid-frame join starting from byte 15 of a WF frame whose bins encode as 'A' (0x41) -> 401 B "AAAA...;"!
    # Also test a 401 B mid-frame suffix that happens to start with a valid prefix "FA"!
    bins_all_A = bytes([255 - ((ord("A") - 0x3E) << 2)] * 400)
    f_all_A = encode_wf_cat_frame(0x0C, 14_074_000, 5, "2", bins_all_A)
    assert f_all_A[15:] == (b"A" * 400) + b";"
    d_mid = CatStreamDemux()
    wfs_m, cats_m = d_mid.feed(f_all_A[15:] + b"FA" + (b"A" * 398) + b";" + b"FA014074000;")
    assert wfs_m == [] and cats_m == [b"FA014074000;"], f"Mid-frame join leaked: {cats_m}"
    assert d_mid.dropped_garbage == 2

    # The initial resync discards a short mid-stream fragment even if it looks like a valid CAT prefix
    d_resync = CatStreamDemux()
    wfs_r, cats_r = d_resync.feed(b"FA123;" + b"FA014074000;")
    assert wfs_r == [] and cats_r == [b"FA014074000;"] and d_resync.dropped_garbage == 1

    # After sync: a WF frame that loses its head, or gets a byte corrupted into ';', leaves a
    # body-only tail that starts with a whitelisted prefix ("NL", "KM"). None may leak as CAT.
    bins_tail = bytes([255 - ((ord(c) - 0x3E) << 2) for c in "NLMNKM" * 66 + "NLKM"])
    f_tail = encode_wf_cat_frame(0x0D, 14_074_000, 5, "2", bins_tail)
    corrupt = bytearray(f_tail)
    corrupt[300] = ord(";")
    d_tail = CatStreamDemux()
    _, cats_t = d_tail.feed(
        f1 + b"FA014074000;" + f_tail[15 + 6 * 50:] + b"SM0042;"  # lost head -> "NLMNKM...KM;"
        + f_tail[-4:] + bytes(corrupt) + f2 + f_tail[-3:]  # "LKM;" / corrupt split / bare "KM;" after a frame
    )
    assert cats_t == [b"FA014074000;", b"SM0042;", b"KM;"], f"WF body tail leaked as CAT: {cats_t}"
    # ...and a bare "KM;" directly after a malformed WF fragment is refused
    _, cats_s = CatStreamDemux().feed(f1 + bytes(corrupt[:301]) + b"KM;" + b"FA014074000;")
    assert cats_s == [b"FA014074000;"], cats_s

    # Real replies keep their place: numeric, IF, MT/KM text, DP (table end), ?; and leading CR/LF/space noise.
    legit = [b"FA014074000;", b"SM0042;", b"IF00001014074000+000000200000;", b"MT001WF_TEST;",
             b"KM4CQ TEST #};", b"DP0;", b"?;", b"KM;", b"WF2;"]
    d_legit = CatStreamDemux()
    _, cats_l = d_legit.feed(f1 + b"\r\n".join(legit) + b" " + legit[0] + b"\x00" + legit[1])
    assert cats_l == legit + legit[:2], f"Legit CAT dropped: {cats_l}"
    for bad in (b"A0123;", b"SW1;", b"FA01407a000;", b"IF;"):
        assert CatStreamDemux()._is_plausible_cat(bad) is False, bad

    # Header fields are exact fixed-width digits; unknown span/mode chars are rejected
    body = f1[15:]
    for hdr in (b"WF-1-00000001A2", b"WF 1+4_074_0052", b"WF0A    1407452", b"WF0A014074000F\x7f",
                b"WF0A014074000A2", b"WF0a01407400052", b"WF0A0140740005G"):
        assert CatStreamDemux._parse_wf(hdr[:15] + body) is None, hdr

    # Drop counters do not depend on how the stream is chunked (4096 -> 512 trim path)
    s = b"WF" + b"Z" * 5000 + b";" + f1
    counts = set()
    for step in (1, 7, 512, len(s)):
        d_c = CatStreamDemux()
        n_wf = sum(len(d_c.feed(s[i : i + step])[0]) for i in range(0, len(s), step))
        counts.add((n_wf, d_c.dropped_malformed_wf, d_c.dropped_garbage))
    assert counts == {(1, 0, 1)}, counts

    # Stress stream: mid-frame join blobs + truncated WF + garbage-prefixed valid WF + MT containing "WF" + normal CAT
    demux = CatStreamDemux()
    stress = (
        b">>>===@@@;"               # mid-frame join garbage -> dropped_garbage (initial resync)
        + f_all_A[15:]              # 401 B "AAAA...;" mid-frame join -> dropped_garbage
        + b"WF09partial_fragment;"  # truncated WF -> dropped_malformed_wf
        + b"FA014074000;"           # normal CAT
        + b"\x00\xFF" + f1          # binary garbage prefix + valid WF -> recover f1, dropped_garbage++
        + b"MT001WF_TEST;"          # stock CAT reply containing "WF" internally -> preserved!
        + b"SM0042;"
        + f2
        + b"WF2;"
        + b"?;"
    )

    all_wf, all_cat = [], []
    for i in range(0, len(stress), 37):
        wfs, cats = demux.feed(stress[i : i + 37])
        all_wf.extend(wfs)
        all_cat.extend(cats)

    assert demux.dropped_malformed_wf == 1, f"dropped_malformed_wf={demux.dropped_malformed_wf}"
    assert demux.dropped_garbage == 3, f"dropped_garbage={demux.dropped_garbage}"
    assert all_cat == [b"FA014074000;", b"MT001WF_TEST;", b"SM0042;", b"WF2;", b"?;"], f"CAT mismatch: {all_cat}"
    assert len(all_wf) == 2
    assert all_wf[0]["seq"] == 0x0A and all_wf[0]["freq_hz"] == 14_074_000 and all_wf[0]["mode"] == "USB"
    assert all_wf[1]["seq"] == 0x0B and all_wf[1]["freq_hz"] == 7_074_000 and all_wf[1]["mode"] == "LSB"
    print("[PASS] CatStreamDemux UTF-8 lossless + resync + AAAA/FA mid-frame rejection + post-sync body-tail rejection "
          "+ reply grammar + strict header + chunk-invariant counters + garbage-prefix recovery + MT-WF verified.")
    for wf in all_wf:
        print(
            f"  seq={wf['seq']:02X} {wf['freq_hz']/1e6:9.6f} MHz {wf['mode']:4s} "
            f"span={wf['span_khz']}kHz |{render_sparkline(wf['bins'], 60)}|"
        )
    return 0


def open_serial_posix(
    dev: str, baud: int, rtscts: bool = False, *, keep_dtr_rts: bool = False, shared: bool = False
) -> tuple[int, list]:
    """Open `dev` raw 8N1 at `baud`, exclusive unless `shared`. Returns `(fd, saved_termios)`;
    pass the saved attributes to `close_serial_posix` on every exit path."""
    baud_const = getattr(termios, f"B{baud}", None)
    if baud_const is None:
        raise ValueError(f"Unsupported POSIX baud constant: {baud}")
    try:
        fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError as e:
        if e.errno == errno.EBUSY:
            raise OSError(e.errno, "port is held exclusively by another program") from None
        raise
    try:
        # TIOCEXCL: the kernel refuses further opens of the tty (Linux, BSD tty drivers).
        # flock: refuses a second cooperating opener (another monitor, pyserial exclusive=True)
        # on drivers that ignore TIOCEXCL, e.g. macOS ptys. `shared` skips both (see module doc).
        if not shared:
            try:
                fcntl.ioctl(fd, termios.TIOCEXCL)
            except OSError as e:
                raise OSError(e.errno, f"cannot lock the port for exclusive use (TIOCEXCL: {e.strerror})") from None
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OSError(errno.EBUSY, "port is already in use by another program (flock)") from None
        saved = termios.tcgetattr(fd)
        attrs = list(saved)
        attrs[0] = 0
        attrs[1] = 0
        cflag = termios.CS8 | termios.CREAD | termios.CLOCAL
        if rtscts and hasattr(termios, "CRTSCTS"):
            cflag |= termios.CRTSCTS
        attrs[2] = cflag
        attrs[3] = 0
        attrs[4] = baud_const
        attrs[5] = baud_const
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        try:
            termios.tcflush(fd, termios.TCIOFLUSH)
            if not keep_dtr_rts:
                # With --rtscts the driver owns RTS for flow control; only DTR is ours to drop.
                _deassert_modem_lines(fd, termios.TIOCM_DTR | (0 if rtscts else termios.TIOCM_RTS))
        except BaseException:
            termios.tcsetattr(fd, termios.TCSANOW, saved)
            raise
    except BaseException:
        os.close(fd)
        raise
    return fd, saved


def _deassert_modem_lines(fd: int, bits: int) -> None:
    """Clear DTR/RTS: on Yaesu USB CAT ports either can be mapped to PTT or CW keying."""
    try:
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack("i", bits))
    except OSError as e:
        if e.errno != errno.ENOTTY:  # ENOTTY: no modem lines (pty / virtual port)
            print(f"warning: could not deassert DTR/RTS ({e.strerror}); check the radio's keying settings",
                  file=sys.stderr)


def close_serial_posix(fd: int, saved_attrs: list) -> None:
    """Restore the termios settings saved at open, then close. Never raises."""
    try:
        termios.tcsetattr(fd, termios.TCSANOW, saved_attrs)
    except (termios.error, OSError):
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def write_all_nonblock(fd: int, data: bytes, timeout_s: float = 0.5) -> None:
    view = memoryview(data)
    written = 0
    deadline = time.monotonic() + timeout_s
    while written < len(data):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Serial write timed out after {written}/{len(data)} bytes")
        _, wready, _ = select.select([], [fd], [], min(0.05, rem))
        if not wready:
            continue
        try:
            n = os.write(fd, view[written:])
            if n > 0:
                written += n
        except BlockingIOError:
            pass


def drain_output_bounded(fd: int, timeout_s: float = 0.5) -> bool:
    """Wait up to `timeout_s` for the tty output queue to empty (TIOCOUTQ == 0). If it does
    not, discard it (TCOFLUSH) so close() cannot block either, and return False.

    Replaces termios.tcdrain(), which waits forever when output is flow-control-stalled
    (CTS held low, wedged USB-serial bridge)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            pending = struct.unpack("i", fcntl.ioctl(fd, termios.TIOCOUTQ, b"\0\0\0\0"))[0]
        except (OSError, AttributeError):
            pending = -1  # unknown: wait out the deadline, then flush
        if pending == 0:
            return True
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    try:
        termios.tcflush(fd, termios.TCOFLUSH)
    except (termios.error, OSError):
        pass
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="FTX-1 WF CAT-2 (SCI0) panadapter stream monitor")
    ap.add_argument("port", nargs="?", help="CAT-2 serial device (e.g. /dev/cu.usbserial-01D1389A1)")
    ap.add_argument("--baud", type=int, default=115200, help="CAT-2 baud (default 115200; min 38400)")
    ap.add_argument("--rate", type=int, default=2, choices=range(1, 10), help="Sweep divider 1..9")
    ap.add_argument("--rtscts", action="store_true", help="Enable hardware RTS/CTS flow control")
    ap.add_argument("--keep-dtr-rts", action="store_true",
                    help="Leave DTR/RTS as the driver set them (default: deassert; they can key PTT/CW)")
    ap.add_argument("--shared", action="store_true",
                    help="Don't lock the port; other programs may open it too (they will split the "
                         "received bytes, so expect torn frames)")
    ap.add_argument("--watchdog", type=float, default=3.0, help="Re-send WFd; after N quiet seconds (0=off)")
    ap.add_argument("--mock", action="store_true", help="Run offline interleaved demux self-test")
    args = ap.parse_args()

    if args.mock:
        return run_mock()
    if not args.port:
        ap.error("Provide a serial port or --mock")

    # The first SIGTERM/SIGHUP/SIGINT raises SystemExit; once shutdown has begun, further
    # signals are ignored so they cannot cut the (bounded) WF0; / restore / close sequence.
    stop = {"requested": False}

    def _handle_term(_signum, _frame):
        if stop["requested"]:
            return
        stop["requested"] = True
        raise SystemExit(0)

    sigs = [getattr(signal, n) for n in ("SIGTERM", "SIGHUP", "SIGINT") if hasattr(signal, n)]
    for sig in sigs:
        signal.signal(sig, _handle_term)

    # Hold signals until the cleanup below is armed, so none can land between open and try.
    signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        fd, saved_attrs = open_serial_posix(args.port, args.baud, rtscts=args.rtscts,
                                            keep_dtr_rts=args.keep_dtr_rts, shared=args.shared)
    except (OSError, ValueError, termios.error) as e:
        stop["requested"] = True  # a signal held during open must not mask the error exit
        signal.pthread_sigmask(signal.SIG_UNBLOCK, sigs)
        msg = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        print(f"error: cannot open {args.port}: {msg}", file=sys.stderr)
        return 1
    demux = CatStreamDemux()
    count = 0
    started = False
    failure = None
    t0 = time.monotonic()
    last_frame_t = t0
    enable_cmd = f"WF{args.rate};".encode("ascii")
    try:
        try:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, sigs)  # a pending signal is delivered here
            # Set before the write: a signal landing mid-write must still send WF0; (harmless
            # if the enable never went out).
            started = True
            write_all_nonblock(fd, enable_cmd)
            while True:
                rready, _, _ = select.select([fd], [], [], 0.2)
                now = time.monotonic()
                if args.watchdog > 0 and (now - last_frame_t) >= args.watchdog:
                    last_frame_t = now
                    try:
                        write_all_nonblock(fd, enable_cmd)
                    except TimeoutError:
                        print("\nwarning: watchdog WF re-enable timed out (output stalled)", file=sys.stderr)
                if not rready:
                    continue
                try:
                    chunk = os.read(fd, 1024)
                except BlockingIOError:
                    continue
                if not chunk:
                    failure = "disconnected (EOF)"
                    break
                wfs, _ = demux.feed(chunk)
                for wf in wfs:
                    count += 1
                    last_frame_t = time.monotonic()
                    fps = count / max(0.001, last_frame_t - t0)
                    # Trim LCD scope frame border bins (index 0 and indices 398..399 read 63 on live hardware)
                    line = render_sparkline(wf["bins"][1:-2], 60)
                    print(
                        f"\rseq={wf['seq']:02X} {wf['freq_hz']/1e6:10.6f}MHz {wf['mode']:4s} "
                        f"span={wf['span_khz']}k fps={fps:4.1f} |{line}|",
                        end="",
                        flush=True,
                    )
        except (KeyboardInterrupt, SystemExit):
            pass
        except OSError as e:  # ENXIO/EIO on USB unplug; enable write timed out
            failure = f"error ({e.strerror or e})"
        finally:
            stop["requested"] = True
            if failure:
                print(f"\nSerial port {failure}.", file=sys.stderr)
            if started:
                print(("" if failure else "\n") + "Stopping stream (sending WF0;)...", file=sys.stderr)
                try:
                    write_all_nonblock(fd, b"WF0;")
                    if not drain_output_bounded(fd):
                        print("warning: serial output stalled; WF0; was discarded unsent", file=sys.stderr)
                except OSError as e:
                    print(f"warning: could not send WF0; ({e.strerror or e})", file=sys.stderr)
    finally:
        stop["requested"] = True
        close_serial_posix(fd, saved_attrs)
    return 1 if failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
