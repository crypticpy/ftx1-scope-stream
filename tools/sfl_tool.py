#!/usr/bin/env python3
"""Clean-room Yaesu FTX-1 .SFL decode / encode / verify tool with typed MC/PC validation.

Recovers the 43-byte repeating subtractive obfuscation key directly from a stock
FTX-1 MAIN .SFL file (ASCII Motorola S-record payload) — no third-party key file
is required.

Both `encode` and `verify` enforce strict payload structure derived from the
stock V01-13 MAIN / V01-10 DISPLAY images, so a non-bootable image (e.g., ASCII
S-records packaged under a PC DISPLAY header, or corrupted/overlapping/
out-of-range S3 records) is rejected:
  - MC (MAIN RX65N): byte-exact stock line format (uppercase hex, every record
    CRLF-terminated, no blank lines), byte count, checksum, 1..16-byte S3 data,
    flash bounds, strictly monotonic non-overlapping addresses, Option-Setting
    Memory left all-0xFF, fixed vector table fully programmed with every vector
    pointing at programmed code, S7 entry == reset vector, and a minimum
    programmed code-flash byte count.
  - PC (DISPLAY RZ/A1H): rejects ASCII S-records, requires the exact stock
    length, validates every ARMv7-A exception vector (in-image, non-self branch
    to AL-condition code; reserved vector 5 = NOP), the reset handler prologue,
    boot SP in RZ/A1H RAM, and the stock product markers at their stock offsets.

`check_only_declared_changes()` diffs a patched decoded payload against stock and
rejects any change outside an explicit list of address regions.

Usage:
  python3 tools/sfl_tool.py verify firmware/FTX-1_MAIN_V0113.SFL firmware/FTX-1_DISPLAY_V0110.SFL
  python3 tools/sfl_tool.py decode <main_ref.SFL> <in.SFL> <out.bin>
  python3 tools/sfl_tool.py encode <main_ref.SFL> <template.SFL> <in.bin> <out.SFL>
"""

import hashlib
import re
import struct
import sys
import zlib
from array import array

HEADER_LEN = 576
KEY_LEN = 43
CRC_TAIL = struct.pack("<I", 0x35C6938F)
SREC_ASCII = set(b"0123456789ABCDEFabcdefS\r\n")
SREC_HEX = set(b"0123456789ABCDEF")

# MAIN RX65N flash bounds: Option-Setting Memory (0xFE7F5D00..0xFE7F5D7F) + 1.5 MB Code Flash
MAIN_OPT_START = 0xFE7F5D00
MAIN_OPT_END = 0xFE7F5D80
MAIN_FLASH_START = 0xFFE80000
MAIN_FLASH_END = 0x100000000
# RX fixed vector table (32 LE words, last one = reset vector). Stock programs all 128 bytes.
MAIN_FIXED_VECT_START = 0xFFFFFF80
MAIN_RESET_VECT = 0xFFFFFFFC
# Unused fixed-vector entries hold the erased value (stock: 20 of 32 entries).
MAIN_UNUSED_VECT = 0xFFFFFFFF
# Longest S3 data field in stock MAIN V01-13 (stock range is 3..16; 67549 of 67572 records are 16).
MAIN_S3_MAX_DATA = 16
# Code-flash bytes programmed by stock MAIN V01-13: 1,080,964 S3 bytes total minus the
# 48 Option-Setting Memory bytes = 1,080,916 (0xFFE80000..0xFFF87DC1 less 3 gap bytes, plus
# the 149 bytes programmed in 0xFFFFFF00..0xFFFFFFFF, which include the fixed vector table). Our patches only modify
# or add bytes, so a valid image never programs fewer code bytes than stock.
MAIN_MIN_CODE_BYTES = 1_080_916

# DISPLAY RZ/A1H link base and image size. Stock DISPLAY V01-10 decodes to exactly
# 2,895,804 bytes and our patches never change the length, so the only size with
# evidence of being safe is the stock size itself: min == max == stock.
DISP_LINK_BASE = 0x60400000
DISP_STOCK_SIZE = 2_895_804
DISP_MIN_SIZE = DISP_STOCK_SIZE
DISP_MAX_SIZE = DISP_STOCK_SIZE
# ARMv7 `NOP` (hint). Stock vector 5 (reserved slot, +0x14) holds it.
DISP_ARM_NOP = 0xE320F000
DISP_RESERVED_VECTOR = 5
# Stock reset handler (target of vector 0, +0x2C) opens with 11 consecutive AL-condition
# instructions; requiring the first 8 defeats zeroed/erased images (0x00000000 has cond 0x0,
# 0xFFFFFFFF has cond 0xF) without depending on the exact instruction bytes.
DISP_RESET_HANDLER_WORDS = 8
# NUL-terminated product strings at their stock file offsets (DISPLAY V01-10 string table).
DISP_PRODUCT_MARKERS = (
    (0xA3AC, b"FTX-1_DISPLAY_V\x00"),
    (0xA408, b"FTX-1_DISPBOOT_V\x00"),
)

# Strict stock S-record line: type 0/3/7, uppercase hex byte pairs only (CRLF stripped by caller).
_MC_LINE_RE = re.compile(rb"S([037])((?:[0-9A-F]{2})+)")
# Sentinel for "no S3 byte programs this address" in the 16-bit MC memory maps.
_UNPROGRAMMED = 0x100
_MC_SEGMENTS = ((MAIN_OPT_START, MAIN_OPT_END), (MAIN_FLASH_START, MAIN_FLASH_END))


def sfl_crc(encoded_payload: bytes) -> int:
    return zlib.crc32(CRC_TAIL, zlib.crc32(encoded_payload)) & 0xFFFFFFFF


def recover_key_from_main_sfl(main_sfl_bytes: bytes) -> bytes:
    """Clean-room recover the 43-byte subtractive key from a stock MAIN .SFL."""
    if len(main_sfl_bytes) < HEADER_LEN + 64:
        raise ValueError(f"MAIN SFL too small ({len(main_sfl_bytes)} B); need >= {HEADER_LEN + 64} B")
    pay = main_sfl_bytes[HEADER_LEN:]
    key = bytearray(KEY_LEN)
    for r in range(KEY_LEN):
        sample = pay[r : r + KEY_LEN * 500 : KEY_LEN]
        cands = [k for k in range(256) if all(((b - k) & 0xFF) in SREC_ASCII for b in sample)]
        if not cands:
            raise ValueError(f"Failed to recover key byte {r} — not a valid MAIN S-record SFL")
        key[r] = max(cands, key=lambda k: sum(((b - k) & 0xFF) in SREC_HEX for b in sample))

    first_line = bytes((pay[i] - key[i % KEY_LEN]) & 0xFF for i in range(64)).splitlines()[0]
    if not first_line.startswith(b"S0"):
        raise ValueError(f"Recovered key did not yield S0 header: {first_line!r}")
    raw = bytes.fromhex(first_line[2:].decode("ascii"))
    if (sum(raw) & 0xFF) != 0xFF:
        raise ValueError("Recovered key failed S0 checksum verification")
    return bytes(key)


def parse_header_meta(header: bytes) -> tuple[str, int, int]:
    text = header.decode("ascii", errors="replace")
    m = re.search(r"^(MC|PC)\s+(\d+)\s+([0-9A-Fa-f]{8})", text, re.MULTILINE)
    if not m:
        raise ValueError("Could not find MC/PC tag line in 576-byte SFL header")
    return m.group(1), int(m.group(2)), int(m.group(3), 16)


def _parse_mc_records(decoded: bytes) -> tuple[list[tuple[int, bytes]], int]:
    """Strictly parse a MAIN (MC) S-record payload into ([(addr, data), ...], S7 entry).

    Enforces the stock MAIN V01-13 text format byte-for-byte: every record is
    `S0`/`S3`/`S7` + uppercase hex pairs terminated by CRLF (the final S7 included),
    with no blank lines, lowercase hex, whitespace, or bare CR/LF. Also enforces
    record framing (byte count, checksum), S0-first / S7-last ordering, the S3
    data length rule, flash bounds, and strictly increasing non-overlapping S3
    addresses. Image-level rules live in `validate_mc_srec`.
    """
    if not decoded.endswith(b"\r\n"):
        raise ValueError("MC payload must end with CRLF after the S7 record (stock does)")
    lines = decoded[:-2].split(b"\r\n")
    if len(lines) < 3:
        raise ValueError("MC payload too short to be a valid S-record image")

    records: list[tuple[int, bytes]] = []
    entry = -1
    prev_end = -1
    last = len(lines)
    for idx, ln in enumerate(lines, 1):
        m = _MC_LINE_RE.fullmatch(ln)
        if m is None:
            raise ValueError(
                f"MC line {idx}: not a strict S0/S3/S7 record (uppercase hex only, CRLF-terminated, "
                f"no blank lines): {ln[:24]!r}"
            )
        rec_type = m.group(1)
        if (idx == 1) != (rec_type == b"0"):
            raise ValueError(f"MC line {idx}: S0 must be the first record and appear only once")
        if (idx == last) != (rec_type == b"7"):
            raise ValueError(f"MC line {idx}: S7 must be the last record and appear only once")
        raw = bytes.fromhex(m.group(2).decode("ascii"))
        if raw[0] != len(raw) - 1:
            raise ValueError(f"MC line {idx}: byte-count mismatch (header={raw[0]}, actual={len(raw) - 1})")
        if (sum(raw) & 0xFF) != 0xFF:
            raise ValueError(f"MC line {idx}: bad S-record checksum")

        if rec_type == b"0":
            if len(raw) < 4:
                raise ValueError(f"MC line {idx}: S0 record too short")
        elif rec_type == b"7":
            if len(raw) != 6:
                raise ValueError(f"MC line {idx}: S7 record must have 4-byte entry address")
            entry = struct.unpack(">I", raw[1:5])[0]
        else:
            if len(raw) < 6:
                raise ValueError(f"MC line {idx}: S3 record too short")
            addr = struct.unpack(">I", raw[1:5])[0]
            data = raw[5:-1]
            data_len = len(data)
            # Upper bound matches the longest stock MAIN S3 record (16 data bytes);
            # lower bound only forbids empty records.
            if not (1 <= data_len <= MAIN_S3_MAX_DATA):
                raise ValueError(f"MC line {idx}: S3 data length {data_len} outside 1..{MAIN_S3_MAX_DATA} bytes")
            in_opt = MAIN_OPT_START <= addr and addr + data_len <= MAIN_OPT_END
            in_code = MAIN_FLASH_START <= addr and addr + data_len <= MAIN_FLASH_END
            if not (in_opt or in_code):
                raise ValueError(f"MC line {idx}: S3 range {addr:#x}..{addr + data_len:#x} outside RX65N flash")
            if addr < prev_end:
                raise ValueError(f"MC line {idx}: S3 address {addr:#x} overlaps/reverses previous end {prev_end:#x}")
            prev_end = addr + data_len
            records.append((addr, data))
    return records, entry


def _mc_memory(records: list[tuple[int, bytes]]) -> list[array]:
    """Flatten parsed S3 records into one 16-bit map per `_MC_SEGMENTS` entry.

    Each element is the programmed byte value (0..255) or `_UNPROGRAMMED`.
    Records must come from `_parse_mc_records` (in-bounds, non-overlapping).
    """
    segs = [array("H", [_UNPROGRAMMED]) * (end - start) for start, end in _MC_SEGMENTS]
    for addr, data in records:
        for (start, end), seg in zip(_MC_SEGMENTS, segs):
            if start <= addr and addr + len(data) <= end:
                seg[addr - start : addr - start + len(data)] = array("H", list(data))
                break
    return segs


def validate_mc_srec(decoded: bytes) -> None:
    """Strictly validate a MAIN (MC) Motorola S-record payload against stock MAIN V01-13 structure."""
    records, entry = _parse_mc_records(decoded)
    osm, code = _mc_memory(records)

    # Stock programs 48 OSM bytes, all 0xFF; we never change OSM. A non-0xFF byte could
    # select big-endian (MDE) or lock out serial programming (SPCC).
    for off, v in enumerate(osm):
        if v != _UNPROGRAMMED and v != 0xFF:
            raise ValueError(
                f"MC Option-Setting Memory byte at {MAIN_OPT_START + off:#x} is {v:#04x}; must stay 0xFF as in stock"
            )

    code_bytes = len(code) - code.count(_UNPROGRAMMED)
    if code_bytes < MAIN_MIN_CODE_BYTES:
        raise ValueError(
            f"MC image programs only {code_bytes} code-flash bytes; stock programs {MAIN_MIN_CODE_BYTES}"
        )

    vt = MAIN_FIXED_VECT_START - MAIN_FLASH_START
    if _UNPROGRAMMED in code[vt:]:
        raise ValueError(
            f"MC fixed vector table {MAIN_FIXED_VECT_START:#x}..{MAIN_FLASH_END - 1:#x} not fully programmed (stock programs all 128 bytes)"
        )
    for vaddr in range(MAIN_FIXED_VECT_START, MAIN_FLASH_END, 4):
        off = vaddr - MAIN_FLASH_START
        target = int.from_bytes(bytes(code[off : off + 4].tolist()), "little")
        if target == MAIN_UNUSED_VECT and vaddr != MAIN_RESET_VECT:
            continue
        if not (MAIN_FLASH_START <= target < MAIN_FIXED_VECT_START) or code[target - MAIN_FLASH_START] == _UNPROGRAMMED:
            raise ValueError(
                f"MC fixed vector at {vaddr:#x} -> {target:#010x} does not point at programmed code flash"
            )

    reset = int.from_bytes(bytes(code[MAIN_RESET_VECT - MAIN_FLASH_START :].tolist()), "little")
    if entry != reset:
        raise ValueError(f"MC S7 entry {entry:#010x} != reset vector {reset:#010x} (stock: both 0xffe80000)")


def _arm_b_target(word: int, offset: int) -> int | None:
    """Image offset targeted by an unconditional ARM `B` (`0xEAxxxxxx`) at `offset`, else None."""
    if (word & 0xFF000000) != 0xEA000000:
        return None
    imm24 = word & 0x00FFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return offset + 8 + (imm24 << 2)


def _is_al_insn(word: int) -> bool:
    """True when the ARM condition field is AL (0xE): excludes 0x00000000 and erased 0xFFFFFFFF."""
    return (word >> 28) == 0xE


def validate_pc_display_bin(decoded: bytes) -> None:
    """Strictly validate a DISPLAY (PC) RZ/A1H ARMv7-A binary image against stock DISPLAY V01-10 structure."""
    if decoded.startswith(b"S0") or decoded.startswith(b"S3"):
        raise ValueError("PC payload starts with ASCII Motorola S-record text, not an ARMv7-A DISPLAY binary")
    if not (DISP_MIN_SIZE <= len(decoded) <= DISP_MAX_SIZE):
        raise ValueError(
            f"PC payload size {len(decoded)} B != stock DISPLAY size {DISP_STOCK_SIZE} B (patches must not change length)"
        )

    # ARMv7-A exception vectors 0..7. Stock: B at every slot except reserved slot 5 = NOP.
    vecs = struct.unpack_from("<8I", decoded, 0)
    reset_target = -1
    for idx, word in enumerate(vecs):
        if idx == DISP_RESERVED_VECTOR:
            if word != DISP_ARM_NOP:
                raise ValueError(f"PC reserved vector {idx} is {word:#010x}; stock holds NOP {DISP_ARM_NOP:#010x}")
            continue
        target = _arm_b_target(word, idx * 4)
        if target is None:
            raise ValueError(f"PC exception vector {idx} is not an unconditional ARM B (stock): {word:#010x}")
        if target == idx * 4:
            raise ValueError(f"PC exception vector {idx} branches to itself ({word:#010x})")
        if not (0 <= target <= len(decoded) - 4):
            raise ValueError(f"PC exception vector {idx} target {DISP_LINK_BASE + target:#010x} outside loaded image")
        tword = struct.unpack_from("<I", decoded, target)[0]
        if not _is_al_insn(tword):
            raise ValueError(
                f"PC exception vector {idx} target {DISP_LINK_BASE + target:#010x} holds {tword:#010x}, not AL-condition ARM code"
            )
        if idx == 0:
            reset_target = target

    # Reset handler prologue must be real code (stock: 11 consecutive AL instructions at +0x2C).
    if reset_target + 4 * DISP_RESET_HANDLER_WORDS > len(decoded):
        raise ValueError("PC reset handler runs past end of image")
    for i, w in enumerate(struct.unpack_from(f"<{DISP_RESET_HANDLER_WORDS}I", decoded, reset_target)):
        if not _is_al_insn(w):
            raise ValueError(
                f"PC reset handler word {i} at {DISP_LINK_BASE + reset_target + 4 * i:#010x} is {w:#010x}, not AL-condition ARM code"
            )

    # Boot SP literal at 0x28 must point into RZ/A1H internal RAM (0x60600000..0x60A00000)
    boot_sp = struct.unpack_from("<I", decoded, 0x28)[0]
    if not (0x60600000 <= boot_sp <= 0x60A00000):
        raise ValueError(f"PC boot SP literal at +0x28 ({boot_sp:#010x}) outside RZ/A1H internal RAM")

    for off, marker in DISP_PRODUCT_MARKERS:
        if decoded[off : off + len(marker)] != marker:
            raise ValueError(f"PC payload missing stock product marker {marker!r} at +{off:#x}")


def _diff_offsets(a, b, chunk: int = 4096):
    """Yield indices where equal-length sequences `a` and `b` differ (chunked for speed)."""
    for base in range(0, len(a), chunk):
        if a[base : base + chunk] != b[base : base + chunk]:
            for i in range(base, min(base + chunk, len(a))):
                if a[i] != b[i]:
                    yield i


def check_only_declared_changes(stock: bytes, patched: bytes, regions: list[tuple[int, int]], *, kind: str) -> None:
    """Raise ValueError if `patched` differs from `stock` anywhere outside `regions`.

    `stock` / `patched` are decoded SFL payloads (as returned by `decode_sfl`).
    `regions` is a list of half-open absolute address ranges [start, end).
    kind="MC": compares the S3 address->byte maps; a stock byte removed or changed,
    or a newly programmed byte, outside every region is an error. Both payloads
    must pass the strict MC record parser.
    kind="PC": compares bytes by address (base DISP_LINK_BASE); lengths must match.
    """
    if kind not in ("MC", "PC"):
        raise ValueError(f"kind must be 'MC' or 'PC', got {kind!r}")
    spans: list[tuple[int, int]] = []
    for r in regions:
        if len(r) != 2 or not all(isinstance(x, int) for x in r) or not (0 <= r[0] < r[1] <= MAIN_FLASH_END):
            raise ValueError(f"invalid region {r!r}; expected (start, end) ints with 0 <= start < end <= 2**32")
        spans.append((r[0], r[1]))

    if kind == "PC":
        if len(stock) != len(patched):
            raise ValueError(f"PC length changed: stock {len(stock)} B, patched {len(patched)} B")
        pairs = [(DISP_LINK_BASE, stock, patched)]
    else:
        s_segs = _mc_memory(_parse_mc_records(stock)[0])
        p_segs = _mc_memory(_parse_mc_records(patched)[0])
        pairs = [(start, s, p) for (start, _), s, p in zip(_MC_SEGMENTS, s_segs, p_segs)]

    def show(v: int) -> str:
        return "--" if v == _UNPROGRAMMED else f"{v:02X}"

    bad: list[str] = []
    for base, s, p in pairs:
        for i in _diff_offsets(s, p):
            addr = base + i
            if not any(lo <= addr < hi for lo, hi in spans):
                bad.append(f"{addr:#010x}: {show(s[i])}->{show(p[i])}")
                if len(bad) >= 8:
                    break
        if len(bad) >= 8:
            break
    if bad:
        raise ValueError(f"{kind} change outside declared regions (first {len(bad)}): " + ", ".join(bad))


def validate_payload(tag: str, decoded: bytes) -> None:
    if tag == "MC":
        validate_mc_srec(decoded)
    elif tag == "PC":
        validate_pc_display_bin(decoded)
    else:
        raise ValueError(f"Unsupported SFL tag: {tag!r}")


def rebuild_header(template_header: bytes, new_file_size: int, new_crc: int) -> bytes:
    """Update the MC/PC size and CRC32 in a 576-byte SFL header while preserving exact length."""
    if len(template_header) != HEADER_LEN:
        raise ValueError(f"Expected {HEADER_LEN}-byte header, got {len(template_header)}")
    text = template_header.decode("ascii")
    m = re.search(r"^((?:MC|PC)\s+)(\d+)(\s+)([0-9A-Fa-f]{8})", text, re.MULTILINE)
    if not m:
        raise ValueError("Could not locate MC/PC tag line in template header")
    old_size_str = m.group(2)
    new_size_str = str(new_file_size)
    delta = len(new_size_str) - len(old_size_str)
    gap = m.group(3)
    if delta > 0:
        if len(gap) <= delta:
            raise ValueError("Not enough padding spaces in header tag line for size growth")
        gap = gap[delta:]
    elif delta < 0:
        gap = gap + (" " * (-delta))
    replacement = f"{m.group(1)}{new_size_str}{gap}{new_crc:08X}"
    new_text = text[: m.start()] + replacement + text[m.end() :]
    out = new_text.encode("ascii")
    if len(out) != HEADER_LEN:
        raise ValueError(f"Header length drifted: {len(out)} != {HEADER_LEN}")
    return out


def decode_sfl(sfl_bytes: bytes, key: bytes, *, validate: bool = False) -> tuple[bytes, bytes]:
    if len(sfl_bytes) < HEADER_LEN:
        raise ValueError(f"SFL too small ({len(sfl_bytes)} B); need >= {HEADER_LEN} B")
    if len(key) != KEY_LEN:
        raise ValueError(f"Expected {KEY_LEN}-byte key, got {len(key)} B")
    hdr, pay = sfl_bytes[:HEADER_LEN], sfl_bytes[HEADER_LEN:]
    tag, hdr_size, hdr_crc = parse_header_meta(hdr)
    calc_crc = sfl_crc(pay)
    if hdr_size != len(sfl_bytes):
        raise ValueError(f"{tag}: header size {hdr_size} != file size {len(sfl_bytes)}")
    if hdr_crc != calc_crc:
        raise ValueError(f"{tag}: header CRC {hdr_crc:08x} != computed {calc_crc:08x}")
    dec = bytes((b - key[i % KEY_LEN]) & 0xFF for i, b in enumerate(pay))
    if validate:
        validate_payload(tag, dec)
    return hdr, dec


def encode_sfl(template_hdr: bytes, plain_payload: bytes, key: bytes, *, validate: bool = True) -> bytes:
    if len(key) != KEY_LEN:
        raise ValueError(f"Expected {KEY_LEN}-byte key, got {len(key)} B")
    tag, _, _ = parse_header_meta(template_hdr)
    if validate:
        validate_payload(tag, plain_payload)
    enc = bytes((b + key[i % KEY_LEN]) & 0xFF for i, b in enumerate(plain_payload))
    crc = sfl_crc(enc)
    new_hdr = rebuild_header(template_hdr, HEADER_LEN + len(enc), crc)
    return new_hdr + enc


def _read_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_file(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd = argv[1]
    try:
        if cmd == "verify":
            main_raw = _read_file(argv[2])
            key = recover_key_from_main_sfl(main_raw)
            print(f"Key recovered cleanly ({len(key)} bytes, sha256={hashlib.sha256(key).hexdigest()[:16]}...)")
            for path in argv[2:]:
                raw = _read_file(path)
                hdr, dec = decode_sfl(raw, key, validate=True)
                reenc = encode_sfl(hdr, dec, key, validate=True)
                if reenc != raw:
                    raise ValueError(f"Round-trip mismatch on {path}!")
                tag, sz, crc = parse_header_meta(hdr)
                print(
                    f"  [PASS] {path}: {tag} size={sz} crc=0x{crc:08X} "
                    f"decoded_len={len(dec)} payload=VALID({tag}) roundtrip=EXACT"
                )
            return 0
        if cmd == "decode":
            if len(argv) != 5:
                print("Usage: sfl_tool.py decode <main_ref.SFL> <in.SFL> <out.bin>", file=sys.stderr)
                return 2
            main_ref, src, out = argv[2:5]
            key = recover_key_from_main_sfl(_read_file(main_ref))
            _, dec = decode_sfl(_read_file(src), key, validate=True)
            _write_file(out, dec)
            print(f"Decoded {src} -> {out} ({len(dec)} bytes, sha256={hashlib.sha256(dec).hexdigest()[:16]}...)")
            return 0
        if cmd == "encode":
            if len(argv) != 6:
                print("Usage: sfl_tool.py encode <main_ref.SFL> <template.SFL> <in.bin> <out.SFL>", file=sys.stderr)
                return 2
            main_ref, tmpl, src, out = argv[2:6]
            key = recover_key_from_main_sfl(_read_file(main_ref))
            tmpl_hdr = _read_file(tmpl)[:HEADER_LEN]
            plain = _read_file(src)
            sfl = encode_sfl(tmpl_hdr, plain, key, validate=True)
            _write_file(out, sfl)
            tag, sz, crc = parse_header_meta(sfl[:HEADER_LEN])
            print(f"Encoded {src} -> {out} ({tag}, size={sz}, crc=0x{crc:08X}, payload=VALID({tag}))")
            return 0
        print(f"Unknown command: {cmd}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
