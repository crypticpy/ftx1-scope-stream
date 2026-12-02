#!/usr/bin/env python3
"""FTX-1 MAIN V01.13 Path-A Scope Stream: Hardened Renesas RX65N Patch, Verifier & Dual-CPU Loopback.

Addresses EVERY CRITICAL, HIGH, MEDIUM, and LOW finding from both adversarial reviews:
  - [C1] Accepts the 403-byte dedicated `0xEF` frame `[0xEF, 0x80|seq6, 0x80|bin6 x 400, check]`
    (0xEF is not a stock SCI1 first-byte opcode). Every other packet, including option `fwupdate`
    `0xF2` (`0xFFF35B8F`), passes straight through to the stock handlers.
  - [C2] Fixed `ADDR_GET_VFO_MODE = 0xFFEC670F` (was off by +2) and checks exact stock prologues on
    every called stock MAIN function (raises on mismatch).
  - [C3] `WF` is matched on the CAT dispatcher's not-found path (`0xFFEA93FF`): the primary table,
    its loop bound (`0xFFEA938E`) and the live DG sub-command operand `0xFFE8035A` ("DP") stay stock,
    so every stock command (including `DGDP;`) dispatches exactly as before; unknown commands other
    than `WF` still set the error flag and get `?;`.
  - [C4] CAT arg offset (`+10` inside struct `0x00800EDC`, where ASCII starts at `+8`).
  - [F1] Self-resyncing `0xEF` frame: every byte after `0xEF` is `0x80|v` (v 6-bit), a range with no
    stock SCI1 first-byte opcode. The per-byte SCI1 hook (`0xFFEA2664`) restarts parsing on any byte
    outside `0x80..0xBF` inside an `0xEF` frame (mirroring the stock timer6 resync at 0xFFEA2632), and
    the length tail (`0xFFEA292B`) clamps the RX target to the 0x405-byte slot.
  - [F3] `WFn;` (n > 0) is refused with `?;` while the CAT-1 (SCI0) baud rate is below 37,500
    (derived from live SMR.CKS / BRR / SEMR.ABCS,BGDM,BRME / MDDR); `WF0;` and `WF;` always work.
  - [C5] Fixed MAIN RX freq getter (`0xFFEC67C3(handle)` with `handle = 0xFFEC6639(4)`), passes 32-bit
    Hz to `0xFFEC7BDD(hz)`, clamps `band_idx >= 18 -> 0`, clamps `freq_hz > 999_999_999 -> 0`.
  - [C6] Dedicated 416-byte `RAM_WF_TX_BUF` (`0x0083C020`) + `CAT1_flush` hook (`0xFFF3E52E`): never
    calls `SCI0_send` while `[0x00008A16] != 0` or `[0x0003D218] != 0` or `SCI0.SSR.TEND == 0`; stock
    CAT replies (`0x000328CE`) get strict priority over `WF` frames (zero mid-frame corruption!).
  - [C7] `WFd;` polls `SCI1` `TEND` (`0xFFEA6D1E == 1`) AND `[0x0003D21E] == 0` (bounded loop) before
    writing `[0xF3, rate, sum8]` and calling `SCI1_send` (`0xFFEA6D0E`).
  - [H1] Pure 6-bit printable ASCII `WF...;` bins (`0xFD - w` = `0x3E + ((255 - raw) >> 2)` =
    `'>'..'}'`), 100% UTF-8/ASCII lossless, zero `;` inside payload. The seq field is 6-bit (`00..3F`).
  - [H3] 32-bit magic guard (`0x57463031` at `0x0083C008`) protects `RAM_WF_STATE` against cold-boot
    non-`.bss` SRAM garbage (verified with `0xA5`-poisoned emulator RAM!).
  - [M1] Monotonic, 16-byte aligned cave `S3` records inserted in ascending address order before `0xFFFFFF00`.
  - [M2] Translates internal mode through stock `0xFFE80378` CAT mode table (`'1','2','7','3',...`).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sfl_tool import check_only_declared_changes, decode_sfl, encode_sfl, recover_key_from_main_sfl
from ftx1_scope_proto import (
    ADDR_CAVE_END as DISP_CAVE_END,
    ADDR_CAVE_START as DISP_CAVE_START,
    ADDR_DEMO_TRACE_800,
    ADDR_UART_RX_PARSE as DISP_RX_PARSE,
    DBASE,
    MiniARMv7Emu,
    RAM_RSPI2_STATS as DISP_RSPI2_STATS,
    RAM_SCOPE_VISIBLE as DISP_SCOPE_VISIBLE,
    RAM_UART_MGR as DISP_UART_MGR,
    SCOPE_UART_OPCODE,
    SCOPE_WIRE_LEN,
    WIRE_SAFE_BASE,
    WIRE_SAFE_MASK,
    apply_writes,
    build_display_patch,
    decode_wf_cat_frame,
    encode_wf_cat_frame,
    install_display_nonblock_stubs,
)

MBASE = 0xFFE80000
MSIZE = 0x180000

# Verified MAIN V01.13 flash addresses
ADDR_CAT_PRIM_DP = 0xFFE8035A        # 'DP': live operand of the DG sub-command matcher (0xFFEAFA02); stays stock
ADDR_CAT_LOOP_BOUND = 0xFFEA938E     # byte inside `75 51 69` (CMP #0x69, R1), primary scan bound; stays stock
ADDR_CAT_MAIN_TASK = 0xFFEA92B5      # CAT_main_task (dispatcher; frame locals at R0)
ADDR_CAT_SCAN = 0xFFEA9327           # copy + toupper of cmd[0..1] into 14[R0], then primary/secondary scans
ADDR_CAT_NOTFOUND = 0xFFEA93FF       # 9 B `MOV.L #0x14B44,R14; MOV.B #1,[R14]`; sole xref 0xFFEA93DE (no match)
ADDR_CAT_JOIN = 0xFFEA9408           # common exit (from 0x93A5, 0x93EF, 0x93FE): `?;` if err flag, then reply
ADDR_CAT_JOIN_END = 0xFFEA943C       # after the reply send
ADDR_CAT_PRIM_HANDLER = 0xFFEA9C5A   # BSR.W target for a primary-table match (R1=struct, R2=idx, R3=len)
ADDR_CAT_SP_HANDLER = 0xFFEA95A5     # secondary entry 0 ('SP')
ADDR_CAT_SEC_HANDLER = 0xFFEA9A91    # secondary entries 1..10
ADDR_CAT_SEND_ERR = 0xFFEB7E25       # sends `?;`
ADDR_CAT_DG_DP_MATCH = 0xFFEAF9EA    # DG handler's sub-command matcher: compares cmd[2..3] with 'DP' @0xFFE8035A
ADDR_CAT_DG_DP_ACTION = 0xFFEB7EFE   # called by the matcher on `DGDP;` (length 5)
ADDR_CAT_SEND_REPLY = 0xFFF3DB68     # (R1=port, R2=0x14730, R3=len)
ADDR_SCI1_RXI_ISR = 0xFFEA2531       # SCI1 RXI ISR (stores RDR at *ptr, BSR.W 0xFFEA260E, ptr++/idx++)
ADDR_SCI1_RX_BYTE = 0xFFEA260E       # per-byte routine (sole caller 0xFFEA2558)
ADDR_SCI1_ISR_ENTRY = 0xFFEA2664     # 6 B `MOV.L #0x3D220,R14`; sole xref 0xFFEA2630 BEQ.B + fall-through
ADDR_SCI1_ISR_IDX_LOAD = 0xFFEA266A  # continuation after the displaced MOV.L
ADDR_SCI1_ISR_DONE = 0xFFEA27DC      # length fix-ups (idx 2/4) -> 0xFFEA292B
ADDR_SCI1_LEN_TAIL = 0xFFEA292B      # 4 B `MOV.L #0xA,R2; MOV.L #6,R1`; xrefs only 0x284A/0x28BB/0x28E6
ADDR_SCI1_LEN_TAIL_CONT = 0xFFEA292F # BSR.A 0xFFEA517C (timer6 restart); RTSD #8
ADDR_SCI1_TIMER_EXPIRED = 0xFFEA51F5 # (R1=6) -> R1 = 1 if the inter-byte timer expired
ADDR_SCI1_TIMER_RESTART = 0xFFEA517C # (R1=6, R2=10)
ADDR_SCI1_PKT_LEN = 0xFFEA6DCF       # ISR completion: store length of the current slot
ADDR_SCI1_SLOT_NEXT = 0xFFEA6D31     # ISR completion: advance write slot
ADDR_SCI1_RX_RESET = 0xFFEA241C      # ISR completion: idx=0, target=R2 (0x204), ptr=new slot
ADDR_SCI1_RX_DISABLE = 0xFFEA25A4    # ISR entry with target <= idx: RX disabled
SCI1_SLOT_BASE = 0x00008A17          # 4 RX slots, stride 0x405 (MUL #0x405 at 0xFFEA6D80)
SCI1_SLOT_LEN = 0x405
ADDR_SCI1_RX_HOOK = 0xFFED4D98       # stock: BSR.A 0xFFEA6CFA (4 bytes)
ADDR_SCI1_POP_RX = 0xFFEA6CFA        # returns R1 = pkt_ptr, sets [0x0003F490] = len
ADDR_SCI1_SEND = 0xFFEA6D0E          # SCI1_send(R1 = buf_ptr, R2 = len)
ADDR_SCI1_TX_READY = 0xFFEA6D1E      # returns (SCI1.SSR >> 2) & 1 (TEND == 1)
ADDR_SCI0_CLR_PEND = 0xFFEA6C62      # clears [0x00008A16] = 0 (CAT-1 TX idle)
ADDR_SCI0_MARK_PEND = 0xFFEA6C6C     # sets [0x00008A16] = 1 (CAT-1 TX busy)
ADDR_SCI0_SEND = 0xFFEA6C85          # SCI0_send(R1 = buf_ptr, R2 = len) -> R1 = 0 (MD_OK)
ADDR_CAT1_FLUSH_HOOK = 0xFFF3E52E    # stock: 60 40 fb e2 b0 f4 03 00 (8 bytes)
ADDR_CAT1_FLUSH_CONT = 0xFFF3E536    # continuation right after MOV.L #0x0003F4B0, R14
ADDR_CAT_RX_PEEK_PORT = 0xFFF3DB31   # returns head port of shared CAT RX FIFO (2=CAT-1, 5=empty)
ADDR_GET_VFO_HANDLE = 0xFFEC6639     # R1=4 (MAIN) -> R1 = vfo handle
ADDR_GET_RX_FREQ = 0xFFEC67C3        # R1=vfo handle -> R1 = MAIN RX 32-bit Hz
ADDR_GET_VFO_MODE = 0xFFEC670F       # R1=vfo handle -> R1 = internal mode (real entry!)
ADDR_GET_BAND_IDX = 0xFFEC7BDD       # R1=32-bit Hz -> R1 = band_idx (0..17, or 0xFF OOB)
ADDR_MODE_ASCII_TBL = 0xFFE80378     # stock CAT mode lookup: b'12735D4B8CAF69E00HIJ0000'
ADDR_MAIN_CAVE = 0xFFF87E00          # inside 480.3 KB empty 0xFF flash (0xFFF87DC2..0xFFFFFF00)

# Verified MAIN V01.13 hardware / RAM addresses
REG_SCI0_SMR = 0x0008A000            # bits 1:0 CKS (n); SCI0 = CAT-1
REG_SCI0_BRR = 0x0008A001
REG_SCI0_SCR = 0x0008A002            # bits 7,5,2 (0xA4) = TIE|TE|TEIE (0 when TEI0 completed)
REG_SCI0_SSR = 0x0008A004            # bit 2 (0x04) = TEND (Transmit End)
REG_SCI0_SEMR = 0x0008A007           # bit 2 BRME, bit 4 ABCS, bit 6 BGDM (bit 3 ABCSE ignored: fail-safe)
REG_SCI0_MDDR = 0x0008A012           # bit-rate modulation M (used only when SEMR.BRME = 1)
REG_SCI1_RDR = 0x0008A025
# F3 baud gate. Async SCI at PCLKB = 60 MHz: B = 60e6 / D, D = (32 >> (ABCS + BGDM)) * 4**n * (N + 1),
# times 256 / M when BRME = 1. The stock CAT-1 menu (index at RAM 0x4AD3, table 0xFFE80074 written by
# 0xFFEA6B64) gives D = 12480 / 6240 / 3120 / 1560 / 520 for 4800 / 9600 / 19200 / 38400 / 115200.
# D <= 1600 <=> B >= 37,500 (38,400 - 2.3 %), which admits the stock 38400 and 115200 settings and
# rejects 19200 and below. Checked as (N + 1) << (2n + 13 - ABCS - BGDM) <= 1600 * M, M = 256 unless BRME.
WF_MAX_BAUD_DIVISOR = 1600
RAM_SCI0_TX_CNT = 0x0003D218         # uint16 remaining bytes in SCI0 TX ISR
RAM_SCI1_TX_CNT = 0x0003D21E         # uint16 remaining bytes in SCI1 TX ISR
RAM_SCI1_RX_IDX = 0x0003D220         # uint16 current RX byte index in SCI1 RX ISR
RAM_SCI1_RX_TARGET = 0x0003D222      # uint16 target RX packet length in SCI1 RX ISR
RAM_SCI1_RX_PTR = 0x008007AC         # uint32 current RX write pointer in SCI1 RX ISR
RAM_CAT_RESP_BUF = 0x00014730        # stock CAT ASCII reply buffer (1044 bytes)
RAM_CAT_ERR_FLAG = 0x00014B44        # set to 1 -> sends '?;'
RAM_CAT_RESP_LEN = 0x0003D268        # uint16 CAT reply length
RAM_TX_STATE = 0x00017B54            # 0 = RX, nonzero = TX
RAM_SCOPE_MODE_SEL = 0x000050F8      # [0x00001451 + 0x3CA7] scope mode selector (2 = FIX)
RAM_SCOPE_SPAN_CTR = 0x00005014      # [0x00001451 + 0x3BC3 + band_idx] CENTER/CURSOR span (0..9)
RAM_SCOPE_SPAN_FIX = 0x00005026      # [0x00001451 + 0x3BD5 + band_idx] FIX span (0..9)
RAM_SCI1_RX_LEN = 0x0003F490         # uint16 length set by 0xFFEA6CFA
RAM_CAT1_TX_BUF = 0x000328CE         # 1044-byte stock CAT-1 reply staging buffer (NEVER touched by WF!)
RAM_CAT1_TX_LEN = 0x0003F4B0         # uint16 stock CAT-1 reply staging length
RAM_CAT1_TX_PEND = 0x00008A16        # uint8 SCI0 TX busy flag (cleared in TEI0 ISR 0xFFEA2284)

# Unused Expansion RAM (highest stock ref 0x0083B3D8; guarded by 32-bit magic for cold-boot safety!)
RAM_WF_STATE = 0x0083C000
#   +0x00: uint8  wf_rate     (0 = OFF, 1..9 = rate divider)
#   +0x01: uint8[3] f3_tx_buf ([0xF3, rate, sum8])
#   +0x04: uint8  span_tmp    (scratch)
#   +0x05: uint8  wf_tx_pend  (1 = 416-byte WF frame ready in RAM_WF_TX_BUF)
#   +0x06: uint8  wf_f3_pend  (1 = 3-byte [0xF3, rate, sum8] queued for non-blocking SCI1 TX)
#   +0x08: uint32 magic       (must equal STATE_MAGIC 0x57463031)
RAM_WF_TX_BUF = 0x0083C020           # Dedicated 416-byte WF...; TX buffer (isolated from 0x000328CE!)
STATE_MAGIC = 0x57463031             # "WF01"


class RXAsm:
    """Minimal, stock-verified Renesas RXv2/v3 assembler."""

    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str, object]] = []

    @property
    def pc(self) -> int:
        return self.base + len(self.buf)

    def label(self, name: str):
        self.labels[name] = self.pc

    def emit(self, bs: bytes):
        self.buf.extend(bs)

    def nop(self):
        self.emit(b"\x03")

    def rts(self):
        self.emit(b"\x02")

    def rtsd(self, imm_bytes: int):
        if not (imm_bytes % 4 == 0 and 0 <= imm_bytes // 4 <= 255):
            raise ValueError('RXAsm operand out of range: imm_bytes % 4 == 0 and 0 <= imm_bytes // 4 <= 255')
        self.emit(bytes([0x67, imm_bytes // 4]))

    def pushm(self, r_lo: int, r_hi: int):
        if not (0 <= r_lo <= r_hi <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= r_lo <= r_hi <= 15')
        self.emit(bytes([0x6E, (r_lo << 4) | r_hi]))

    def popm(self, r_lo: int, r_hi: int):
        if not (0 <= r_lo <= r_hi <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= r_lo <= r_hi <= 15')
        self.emit(bytes([0x6F, (r_lo << 4) | r_hi]))

    def mov_imm_u4(self, imm4: int, rd: int):
        if not (0 <= imm4 <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= imm4 <= 15')
        self.emit(bytes([0x66, (imm4 << 4) | rd]))

    def mov_imm32(self, imm32, rd: int):
        if isinstance(imm32, str):
            self.fixups.append((len(self.buf) + 2, "imm32", imm32))
            self.emit(bytes([0xFB, (rd << 4) | 0x02, 0, 0, 0, 0]))
        else:
            self.emit(bytes([0xFB, (rd << 4) | 0x02]) + struct.pack("<I", imm32 & 0xFFFFFFFF))

    def mov_reg(self, rs: int, rd: int):
        self.emit(bytes([0xEF, (rs << 4) | rd]))

    def movu_b_reg(self, rs: int, rd: int):
        self.emit(bytes([0x5B, (rs << 4) | rd]))

    def movu_b_ind(self, rs: int, rd: int):
        self.emit(bytes([0x58, (rs << 4) | rd]))

    def movu_b_disp8(self, disp: int, rs: int, rd: int):
        if not (0 <= disp <= 255):
            raise ValueError('RXAsm operand out of range: 0 <= disp <= 255')
        self.emit(bytes([0x59, (rs << 4) | rd, disp]))

    def movu_b_postinc(self, rs: int, rd: int):
        if not (rs != rd):
            raise ValueError('RXAsm operand out of range: rs != rd')
        self.movu_b_ind(rs, rd)
        self.add_imm_u4(1, rs)

    def movu_w_ind(self, rs: int, rd: int):
        self.emit(bytes([0x5C, (rs << 4) | rd]))

    def movu_w_disp8(self, disp: int, rs: int, rd: int):
        if not (disp % 2 == 0 and 0 <= disp <= 510):
            raise ValueError('RXAsm operand out of range: disp % 2 == 0 and 0 <= disp <= 510')
        self.emit(bytes([0x5D, (rs << 4) | rd, disp // 2]))

    def mov_l_ind(self, rs: int, rd: int):
        self.emit(bytes([0xEC, (rs << 4) | rd]))

    def mov_l_disp8_load(self, disp: int, rs: int, rd: int):
        if not (disp % 4 == 0 and 0 <= disp <= 1020):
            raise ValueError('RXAsm operand out of range: disp % 4 == 0 and 0 <= disp <= 1020')
        self.emit(bytes([0xED, (rs << 4) | rd, disp // 4]))

    def mov_l_store_disp8(self, rs: int, disp: int, rd: int):
        """MOV.L Rs, disp[Rd] (E7 <Rd:Rs> <disp/4>, verified in stock RXv2)."""
        if not (disp % 4 == 0 and 0 <= disp <= 1020):
            raise ValueError('RXAsm operand out of range: disp % 4 == 0 and 0 <= disp <= 1020')
        self.emit(bytes([0xE7, (rd << 4) | rs, disp // 4]))

    def mov_b_store(self, rs: int, rd: int):
        self.emit(bytes([0xC3, (rd << 4) | rs]))

    def mov_b_store_disp8(self, rs: int, disp: int, rd: int):
        if not (0 <= disp <= 255):
            raise ValueError('RXAsm operand out of range: 0 <= disp <= 255')
        self.emit(bytes([0xC7, (rd << 4) | rs, disp]))

    def mov_b_store_postinc(self, rs: int, rd: int):
        if not (rs != rd):
            raise ValueError('RXAsm operand out of range: rs != rd')
        self.mov_b_store(rs, rd)
        self.add_imm_u4(1, rd)

    def mov_b_imm_store(self, imm8: int, rd: int):
        self.emit(bytes([0xF8, (rd << 4) | 0x04, imm8 & 0xFF]))

    def mov_b_imm_store_disp8(self, imm8: int, disp: int, rd: int):
        if not (0 <= disp <= 255):
            raise ValueError('RXAsm operand out of range: 0 <= disp <= 255')
        self.emit(bytes([0xF9, (rd << 4) | 0x04, disp, imm8 & 0xFF]))

    def mov_w_imm_store(self, imm16: int, rd: int):
        self.emit(bytes([0xF8, (rd << 4) | 0x09]) + struct.pack("<H", imm16 & 0xFFFF))

    def cmp_imm_u4(self, imm4: int, rd: int):
        if not (0 <= imm4 <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= imm4 <= 15')
        self.emit(bytes([0x61, (imm4 << 4) | rd]))

    def cmp_imm8(self, imm8: int, rd: int):
        if not (0 <= imm8 <= 255):
            raise ValueError('RXAsm operand out of range: 0 <= imm8 <= 255')
        self.emit(bytes([0x75, 0x50 | rd, imm8]))

    def cmp_imm16(self, imm16: int, rd: int):
        self.emit(bytes([0x76, rd]) + struct.pack("<h", imm16))

    def cmp_reg(self, rs: int, rd: int):
        self.emit(bytes([0x47, (rs << 4) | rd]))

    def add_imm_u4(self, imm4: int, rd: int):
        if not (0 <= imm4 <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= imm4 <= 15')
        self.emit(bytes([0x62, (imm4 << 4) | rd]))

    def add_imm8(self, imm8_signed: int, rd: int):
        self.emit(bytes([0x71, (rd << 4) | rd, imm8_signed & 0xFF]))

    def add_reg(self, rs: int, rd: int):
        self.emit(bytes([0x4B, (rs << 4) | rd]))

    def sub_imm_u4(self, imm4: int, rd: int):
        if not (0 <= imm4 <= 15):
            raise ValueError('RXAsm operand out of range: 0 <= imm4 <= 15')
        self.emit(bytes([0x60, (imm4 << 4) | rd]))

    def sub_reg(self, rs: int, rd: int):
        self.emit(bytes([0x43, (rs << 4) | rd]))

    def and_imm8(self, imm8: int, rd: int):
        if not (0 <= imm8 <= 127):
            raise ValueError(f"75 2r sign-extends; use movu_b_reg or and_imm16 for {imm8:#x}")
        self.emit(bytes([0x75, 0x20 | rd, imm8]))

    def and_imm16(self, imm16: int, rd: int):
        if not (0 <= imm16 <= 0x7FFF):
            raise ValueError(f"76 2r sign-extends; imm16={imm16:#x} must be 0..0x7FFF")
        self.emit(bytes([0x76, 0x20 | rd]) + struct.pack("<h", imm16))

    def or_imm16(self, imm16: int, rd: int):
        if not (0 <= imm16 <= 0x7FFF):
            raise ValueError(f"76 3r sign-extends; imm16={imm16:#x} must be 0..0x7FFF")
        self.emit(bytes([0x76, 0x30 | rd]) + struct.pack("<h", imm16))

    def mov_l_store(self, rs: int, rd: int):
        """MOV.L Rs, [Rd] (E3 <Rd:Rs>)."""
        self.emit(bytes([0xE3, (rd << 4) | rs]))

    def shlr_imm(self, imm5: int, rd: int):
        if not (1 <= imm5 <= 31):
            raise ValueError('RXAsm operand out of range: 1 <= imm5 <= 31')
        self.emit(bytes([0x68 | ((imm5 >> 4) & 1), ((imm5 & 0xF) << 4) | rd]))

    def shll_imm(self, imm5: int, rd: int):
        if not (1 <= imm5 <= 31):
            raise ValueError('RXAsm operand out of range: 1 <= imm5 <= 31')
        self.emit(bytes([0x6C | ((imm5 >> 4) & 1), ((imm5 & 0xF) << 4) | rd]))

    def bra_a(self, target):
        self.fixups.append((len(self.buf), "bra_a", target))
        self.emit(b"\x04\x00\x00\x00")

    def bsr_a(self, target):
        self.fixups.append((len(self.buf), "bsr_a", target))
        self.emit(b"\x05\x00\x00\x00")

    def bcc_b(self, cond_opcode: int, target: str):
        self.fixups.append((len(self.buf), "bcc_b", target))
        self.emit(bytes([cond_opcode, 0x00]))

    def bcc_w(self, cond_opcode: int, target: str):
        self.fixups.append((len(self.buf), "bcc_w", target))
        self.emit(bytes([cond_opcode, 0x00, 0x00]))

    def finalize(self) -> bytes:
        for off, kind, tgt in self.fixups:
            if kind == "imm32":
                struct.pack_into("<I", self.buf, off, self.labels[tgt] & 0xFFFFFFFF)
                continue
            pc = self.base + off
            dest = tgt if isinstance(tgt, int) else self.labels[tgt]
            diff = dest - pc
            if kind in ("bra_a", "bsr_a"):
                if not (-0x800000 <= diff < 0x800000):
                    raise ValueError('RXAsm operand out of range: -0x800000 <= diff < 0x800000')
                d24 = diff & 0xFFFFFF
                self.buf[off + 1] = d24 & 0xFF
                self.buf[off + 2] = (d24 >> 8) & 0xFF
                self.buf[off + 3] = (d24 >> 16) & 0xFF
            elif kind == "bcc_b":
                if not (-128 <= diff <= 127):
                    raise ValueError(f"8-bit branch out of range at {pc:#x} -> {tgt}: {diff}")
                self.buf[off + 1] = diff & 0xFF
            elif kind == "bcc_w":
                if not (-32768 <= diff <= 32767):
                    raise ValueError(f"16-bit branch out of range at {pc:#x} -> {tgt}: {diff}")
                struct.pack_into("<h", self.buf, off + 1, diff)
        return bytes(self.buf)


def build_main_patch(main_flash: bytes) -> tuple[bytearray, dict]:
    """Assemble and apply hardened Path-A hooks onto a copy of stock MAIN V01.13 flash."""
    patched = bytearray(main_flash)

    # Exact stock bytes at EVERY hook site, every displaced instruction, and EVERY called stock
    # function prologue (explicit raises, not assert, so `python3 -O` keeps the guard).
    for addr, want in [
        (ADDR_CAT_PRIM_DP, b"DP"),                                    # must stay stock (F2)
        (ADDR_CAT_LOOP_BOUND - 2, bytes.fromhex("755169")),           # must stay stock (F2)
        (ADDR_CAT_NOTFOUND, bytes.fromhex("fbe2444b0100f8e401")),     # MOV.L #0x14B44,R14; MOV.B #1,[R14]
        (ADDR_CAT_JOIN, bytes.fromhex("fbe2444b0100")),
        (ADDR_SCI1_ISR_ENTRY, bytes.fromhex("fbe220d20300")),         # MOV.L #0x3D220,R14
        (ADDR_SCI1_ISR_DONE, bytes.fromhex("fbe220d20300")),
        (ADDR_SCI1_LEN_TAIL, bytes.fromhex("66a26661054d2800")),      # MOV.L #0xA,R2; MOV.L #6,R1; BSR.A 0x517C
        (ADDR_SCI1_RX_HOOK, bytes.fromhex("05621ffd")),
        (ADDR_CAT1_FLUSH_HOOK, bytes.fromhex("6040fbe2b0f40300")),
        (ADDR_GET_VFO_MODE, bytes.fromhex("60c08289")),
        (ADDR_GET_RX_FREQ, bytes.fromhex("7100f083")),
        (ADDR_GET_BAND_IDX, bytes.fromhex("7100f0a0")),
        (ADDR_SCI0_CLR_PEND, bytes.fromhex("fbe2168a0000f8e40002")),
        (ADDR_SCI0_MARK_PEND, bytes.fromhex("fbe2168a0000f8e40102")),
        (ADDR_SCI0_SEND, bytes.fromhex("6080a009900a")),
        (ADDR_CAT_RX_PEEK_PORT, bytes.fromhex("6080fbe258b68200")),
        (ADDR_MODE_ASCII_TBL, b"12735D4B8CAF69E0"),
    ]:
        got = bytes(patched[addr - MBASE : addr - MBASE + len(want)])
        if got != want:
            raise ValueError(f"MAIN stock bytes at {addr:#010x} are {got.hex()}, expected {want.hex()}")

    a = RXAsm(ADDR_MAIN_CAVE)

    # =========================================================================
    # Helper 1: wf_ensure_init() -> ensures [RAM_WF_STATE + 8] == STATE_MAGIC;
    #   if not (cold boot SRAM garbage!), zeroes wf_rate, wf_tx_pend, wf_f3_pend
    #   and sets magic. Returns R5 = RAM_WF_STATE. Clobbers R1, R2, R5.
    # =========================================================================
    a.label("wf_ensure_init")
    a.mov_imm32(RAM_WF_STATE, 5)
    a.mov_l_disp8_load(8, 5, 1)
    a.mov_imm32(STATE_MAGIC, 2)
    a.cmp_reg(2, 1)
    a.bcc_b(0x20, "wf_init_ok")
    a.mov_b_imm_store(0, 5)              # wf_rate = 0
    a.mov_b_imm_store_disp8(0, 5, 5)     # wf_tx_pend = 0
    a.mov_b_imm_store_disp8(0, 6, 5)     # wf_f3_pend = 0
    a.mov_l_store_disp8(2, 8, 5)         # magic = STATE_MAGIC
    a.label("wf_init_ok")
    a.rts()

    # =========================================================================
    # Helper 2: wf_try_send_f3() -> non-blocking deferred SCI1 TX for [0xF3, rate, sum8]:
    #   - If wf_f3_pend == 0 or SCI1 is busy -> returns immediately (ZERO superloop stall!).
    #   - If SCI1 is idle -> sends 3-byte 0xF3 via 0xFFEA6D0E, verifies R1==0 (MD_OK),
    #     clears wf_f3_pend, and drains the 3 bytes (~87 us @ 345.6k, bounded 1500 iters)
    #     so no stock SCI1_send caller can splice mid-0xF3!
    #   - Clobbers ONLY caller-saved R1, R2, R4, R5, R14, R15.
    # =========================================================================
    a.label("wf_try_send_f3")
    a.bsr_a("wf_ensure_init")            # R5 = RAM_WF_STATE
    a.movu_b_disp8(6, 5, 1)              # wf_f3_pend
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "f3_done")
    a.bsr_a(ADDR_SCI1_TX_READY)          # R1 = SCI1.SSR.TEND (0 or 1); clobbers R1, R14
    a.cmp_imm_u4(1, 1)
    a.bcc_b(0x21, "f3_done")
    a.mov_imm32(RAM_SCI1_TX_CNT, 14)
    a.movu_w_ind(14, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x21, "f3_done")
    a.mov_imm32(RAM_WF_STATE + 1, 1)     # R1 = &f3_tx_buf[0]
    a.mov_imm_u4(3, 2)                   # R2 = 3 bytes
    a.bsr_a(ADDR_SCI1_SEND)              # returns R1 = 0 (MD_OK)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x21, "f3_done")             # unexpected busy -> retry next tick
    a.mov_imm32(RAM_WF_STATE, 14)
    a.mov_b_imm_store_disp8(0, 6, 14)    # wf_f3_pend = 0
    # Bounded post-send drain (~87 us for 3 bytes @ 345.6k 8N2) closes stock SCI1 splice window!
    a.mov_imm32(1500, 4)
    a.label("f3_drain")
    a.bsr_a(ADDR_SCI1_TX_READY)          # clobbers R1, R14 (preserves R4!)
    a.cmp_imm_u4(1, 1)
    a.bcc_b(0x21, "f3_drain_next")
    a.mov_imm32(RAM_SCI1_TX_CNT, 14)
    a.movu_w_ind(14, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "f3_done")
    a.label("f3_drain_next")
    a.sub_imm_u4(1, 4)
    a.bcc_b(0x21, "f3_drain")
    a.label("f3_done")
    a.rts()

    # =========================================================================
    # Helper 3: wf_baud_ok() -> R1 = 1 if the CAT-1 (SCI0) bit rate is >= 37,500, else 0 (F3).
    #   Reads the live SCI0 SMR.CKS (n), BRR (N), SEMR.ABCS/BGDM/BRME and MDDR (M) and checks
    #   (N + 1) << (2n + 13 - ABCS - BGDM) <= WF_MAX_BAUD_DIVISOR * M   (M = 256 unless BRME),
    #   i.e. D * 256 <= 1600 * M with D the async divisor (see WF_MAX_BAUD_DIVISOR). SEMR.ABCSE is
    #   ignored, which can only over-estimate D and so only ever refuses (fail-safe).
    #   1600 * M = (M << 10) + (M << 9) + (M << 6). Clobbers R1-R5, R14.
    # =========================================================================
    a.label("wf_baud_ok")
    a.mov_imm32(REG_SCI0_SMR, 14)
    a.movu_b_ind(14, 2)                  # SMR
    a.and_imm8(0x03, 2)                  # n = CKS
    a.shll_imm(1, 2)                     # 2n
    a.add_imm_u4(13, 2)                  # 2n + 13
    a.movu_b_disp8(REG_SCI0_SEMR - REG_SCI0_SMR, 14, 3)  # SEMR
    a.mov_reg(3, 4)
    a.and_imm8(0x10, 4)                  # ABCS
    a.bcc_b(0x20, "baud_no_abcs")
    a.sub_imm_u4(1, 2)
    a.label("baud_no_abcs")
    a.mov_reg(3, 4)
    a.and_imm8(0x40, 4)                  # BGDM
    a.bcc_b(0x20, "baud_no_bgdm")
    a.sub_imm_u4(1, 2)
    a.label("baud_no_bgdm")
    a.movu_b_disp8(REG_SCI0_BRR - REG_SCI0_SMR, 14, 1)   # N = BRR
    a.add_imm_u4(1, 1)                   # N + 1 (1..256)
    a.label("baud_shift")                # R2 = 2n + 13 - ABCS - BGDM >= 11, so the loop runs
    a.shll_imm(1, 1)
    a.sub_imm_u4(1, 2)
    a.bcc_b(0x21, "baud_shift")          # R1 = D * 256 (<= 256 << 19)
    a.mov_imm32(256, 5)                  # M = 256 (no modulation)
    a.and_imm8(0x04, 3)                  # BRME
    a.bcc_b(0x20, "baud_have_m")
    a.movu_b_disp8(REG_SCI0_MDDR - REG_SCI0_SMR, 14, 5)  # M = MDDR
    a.label("baud_have_m")
    if WF_MAX_BAUD_DIVISOR != (1 << 10) + (1 << 9) + (1 << 6):
        raise ValueError("wf_baud_ok computes 1600 * M as (M << 10) + (M << 9) + (M << 6)")
    a.mov_reg(5, 4)
    a.shll_imm(10, 4)
    a.mov_reg(5, 3)
    a.shll_imm(9, 3)
    a.add_reg(3, 4)
    a.shll_imm(6, 5)
    a.add_reg(5, 4)                      # R4 = 1600 * M
    a.cmp_reg(4, 1)                      # D*256 - 1600*M
    a.bcc_b(0x25, "baud_ok_yes")         # BLEU
    a.mov_imm_u4(0, 1)
    a.rts()
    a.label("baud_ok_yes")
    a.mov_imm_u4(1, 1)
    a.rts()

    # =========================================================================
    # 1. main_cat_unknown (replaces 0xFFEA93FF `MOV.L #0x14B44,R14; MOV.B #1,[R14]`, 9 bytes):
    #    the CAT_main_task path taken ONLY when neither the primary (0xFFE80288, 105 entries) nor
    #    the secondary (0xFFE8035C, 11 entries) table matched (sole xref: 0xFFEA93DE BEQ.B).
    #    Every stock command is dispatched before this point, so stock behaviour is unchanged.
    #    Frame: 14[R0..] = cmd[0..1] upper-cased in place by 0xFFEA4170, 10[R0] = length word
    #    (struct 0x00800EDC +0, counts the ';'). Not "WF": replay the displaced error-flag write.
    #    Both paths rejoin at 0xFFEA9408, which sends `?;` if the flag is set (and 7[R0] == 0)
    #    and then any reply staged in 0x14730 / 0x3D268. Caller-saved regs are dead there.
    # =========================================================================
    a.label("main_cat_unknown")
    a.movu_b_disp8(14, 0, 14)
    a.cmp_imm8(ord("W"), 14)
    a.bcc_b(0x21, "cat_not_wf")
    a.movu_b_disp8(15, 0, 14)
    a.cmp_imm8(ord("F"), 14)
    a.bcc_b(0x21, "cat_not_wf")
    a.movu_w_disp8(10, 0, 2)             # R2 = command length (incl. ';')
    a.bsr_a("wf_cmd")
    a.bra_a(ADDR_CAT_JOIN)
    a.label("cat_not_wf")
    a.mov_imm32(RAM_CAT_ERR_FLAG, 14)    # displaced: MOV.L #0x14B44, R14
    a.mov_b_imm_store(1, 14)             # displaced: MOV.B #1, [R14]
    a.bra_a(ADDR_CAT_JOIN)

    # wf_cmd(R2 = length): `WF;` -> reply `WFd;`; `WFd;` (d = 0..9) -> set rate; else error flag.
    # `WFd;` with d > 0 is refused (error flag -> `?;`) while wf_baud_ok() == 0 (F3).
    # Clobbers R1-R5, R14, R15; preserves R6-R13.
    a.label("wf_cmd")
    a.pushm(6, 7)
    a.mov_reg(2, 7)                      # R7 = length
    a.bsr_a("wf_ensure_init")            # R5 = RAM_WF_STATE (cold-boot safe!)
    a.cmp_imm_u4(3, 7)                   # "WF;" -> read
    a.bcc_b(0x20, "wf_read")
    a.cmp_imm_u4(4, 7)                   # "WFd;" -> set
    a.bcc_b(0x21, "wf_err")

    # Parse ASCII digit at struct offset +10 (+8 header + 2 "WF")!
    a.mov_imm32(0x00800EDC, 3)
    a.movu_b_disp8(10, 3, 6)             # R6 = ascii_cmd[2]
    a.add_imm8(-0x30, 6)
    a.cmp_imm_u4(9, 6)
    a.bcc_b(0x24, "wf_err")              # BGTU: not '0'..'9'
    a.cmp_imm_u4(0, 6)
    a.bcc_b(0x20, "wf_set")              # WF0; (disable) is always accepted
    a.bsr_a("wf_baud_ok")
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "wf_err")              # CAT-1 too slow for 416-byte frames -> `?;`

    # Non-blocking update + queue [0xF3, rate, sum8]; fires immediately if SCI1 idle,
    # otherwise flushed automatically from main_cat1_flush_hook on next idle tick!
    a.label("wf_set")
    a.mov_imm32(RAM_WF_STATE, 5)
    a.mov_b_store(6, 5)                  # wf_rate = rate (0..9)
    a.mov_b_imm_store_disp8(0, 5, 5)     # clear stale wf_tx_pend on rate change/disable
    a.mov_b_imm_store_disp8(0xF3, 1, 5)
    a.mov_b_store_disp8(6, 2, 5)
    a.mov_reg(6, 1)
    a.add_imm8(-0x0D, 1)                 # (0xF3 + rate) & 0xFF
    a.mov_b_store_disp8(1, 3, 5)
    a.mov_b_imm_store_disp8(1, 6, 5)     # wf_f3_pend = 1
    a.bsr_a("wf_try_send_f3")
    a.popm(6, 7)
    a.rts()

    a.label("wf_read")
    a.movu_b_ind(5, 6)                   # R6 = wf_rate (guaranteed 0..9 by wf_ensure_init)
    a.add_imm8(0x30, 6)
    a.mov_imm32(RAM_CAT_RESP_BUF, 5)
    a.mov_b_imm_store(ord("W"), 5)
    a.mov_b_imm_store_disp8(ord("F"), 1, 5)
    a.mov_b_store_disp8(6, 2, 5)
    a.mov_b_imm_store_disp8(ord(";"), 3, 5)
    a.mov_imm32(RAM_CAT_RESP_LEN, 5)
    a.mov_w_imm_store(4, 5)
    a.popm(6, 7)
    a.rts()

    a.label("wf_err")
    a.mov_imm32(RAM_CAT_ERR_FLAG, 5)
    a.mov_b_imm_store(1, 5)
    a.popm(6, 7)
    a.rts()

    # =========================================================================
    # 2. main_sci1_rx_hook (from 0xFFED4D98 `BSR.A 0xFFEA6CFA`):
    #    ONLY intercepts dedicated unused opcode `[0xEF, seq, bin[0..399], check]` (len == 403),
    #    where every byte after 0xEF is 0x80|v (v 6-bit) and check = 0x80 | (sum(pkt[0..401]) & 0x3F).
    #    ALL stock opcodes (including 100% of `0xF2` option-fwupdate blocks, even when WF is
    #    active!) pass straight through untouched!
    # =========================================================================
    a.label("main_sci1_rx_hook")
    a.bsr_a(ADDR_SCI1_POP_RX)       # R1 = pkt_ptr, [RAM_SCI1_RX_LEN] = len
    a.cmp_imm_u4(0, 1)
    a.bcc_w(0x3A, "rx_passthrough")
    a.movu_b_ind(1, 2)
    a.cmp_imm8(SCOPE_UART_OPCODE, 2)  # dedicated 0xEF opcode (ZERO 0xF2 collision!)
    a.bcc_w(0x3B, "rx_passthrough")
    a.mov_imm32(RAM_SCI1_RX_LEN, 3)
    a.movu_w_ind(3, 2)
    a.cmp_imm16(SCOPE_WIRE_LEN, 2)  # exact 403 bytes
    a.bcc_w(0x3B, "rx_passthrough")

    a.pushm(6, 12)
    a.mov_reg(1, 6)                 # R6 = pkt_ptr

    # Verify every byte pkt[1..401] is in 0x80..0xBF and pkt[402] == 0x80 | (sum(pkt[0..401]) & 0x3F)
    a.mov_reg(6, 8)
    a.add_imm_u4(1, 8)              # R8 = &pkt[1]
    a.mov_imm32(SCOPE_UART_OPCODE, 9)  # running sum starts with pkt[0] = 0xEF
    a.mov_imm32(SCOPE_WIRE_LEN - 2, 10)
    a.label("ck_loop")
    a.movu_b_postinc(8, 2)
    a.add_reg(2, 9)
    a.and_imm16(WIRE_SAFE_MASK, 2)
    a.cmp_imm8(WIRE_SAFE_BASE, 2)
    a.bcc_w(0x3B, "rx_consume_exit")  # byte outside 0x80..0xBF -> drop
    a.sub_imm_u4(1, 10)
    a.bcc_b(0x21, "ck_loop")
    a.and_imm8(0x3F, 9)
    a.or_imm16(WIRE_SAFE_BASE, 9)   # R9 = expected check byte
    a.movu_b_ind(8, 2)              # pkt[402]
    a.cmp_reg(2, 9)
    a.bcc_w(0x3B, "rx_consume_exit")

    # F3: drop frames while the CAT-1 link is too slow (baud changed after WFn; was accepted)
    a.bsr_a("wf_baud_ok")           # clobbers R1-R5, R14 only
    a.cmp_imm_u4(0, 1)
    a.bcc_w(0x3A, "rx_consume_exit")

    # Cold-boot-safe state check + wf_rate != 0 + wf_tx_pend == 0 + RX mode + SCI0 idle
    a.bsr_a("wf_ensure_init")       # R5 = RAM_WF_STATE
    a.movu_b_ind(5, 2)              # wf_rate
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3A, "rx_consume_exit")
    a.movu_b_disp8(5, 5, 2)         # wf_tx_pend (if previous WF not yet flushed, drop cleanly)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3B, "rx_consume_exit")

    a.mov_imm32(RAM_TX_STATE, 7)
    a.movu_b_ind(7, 2)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3B, "rx_consume_exit")  # TX active -> suppress

    # Ensure SCI0 is 100% idle (PEND==0, TX_CNT==0, SSR.TEND==1, SCR&(TIE|TE|TEIE)==0)
    # so RAM_WF_TX_BUF is NEVER torn while SCI0 TX ISR reads it!
    a.mov_imm32(RAM_CAT1_TX_PEND, 7)
    a.movu_b_ind(7, 2)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3B, "rx_consume_exit")
    a.mov_imm32(RAM_SCI0_TX_CNT, 7)
    a.movu_w_ind(7, 2)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3B, "rx_consume_exit")
    a.mov_imm32(REG_SCI0_SSR, 7)
    a.movu_b_ind(7, 2)
    a.and_imm8(0x04, 2)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3A, "rx_consume_exit")
    a.mov_imm32(REG_SCI0_SCR, 7)
    a.movu_b_ind(7, 2)
    a.and_imm16(0x00A4, 2)
    a.cmp_imm_u4(0, 2)
    a.bcc_w(0x3B, "rx_consume_exit")

    # Query live MAIN RX Hz (0xFFEC67C3), MAIN mode (0xFFEC670F), and per-band span (0xFFEC7BDD(hz))!
    a.mov_imm_u4(4, 1)              # R1 = 4 (MAIN VFO)
    a.bsr_a(ADDR_GET_VFO_HANDLE)
    a.mov_reg(1, 8)                 # R8 = MAIN vfo handle
    a.bsr_a(ADDR_GET_RX_FREQ)
    a.mov_reg(1, 11)                # R11 = MAIN RX freq in Hz

    a.mov_reg(8, 1)
    a.bsr_a(ADDR_GET_VFO_MODE)
    a.mov_reg(1, 12)                # R12 = internal mode index

    # Active band_idx = ADDR_GET_BAND_IDX(freq_hz), clamped to 0..17!
    a.mov_reg(11, 1)
    a.bsr_a(ADDR_GET_BAND_IDX)      # R1 = band_idx (0..17 or 0xFF OOB)
    a.cmp_imm8(18, 1)
    a.bcc_b(0x23, "band_ok")        # BLTU (< 18)
    a.mov_imm_u4(0, 1)              # clamp OOB -> 0
    a.label("band_ok")
    a.mov_reg(1, 10)                # R10 = safe band_idx (0..17)

    a.mov_imm32(RAM_SCOPE_MODE_SEL, 8)
    a.movu_b_ind(8, 2)
    a.cmp_imm_u4(2, 2)
    a.bcc_b(0x20, "span_is_fix")
    a.mov_imm32(RAM_SCOPE_SPAN_CTR, 8)
    a.bcc_b(0x2E, "span_load")
    a.label("span_is_fix")
    a.mov_imm32(RAM_SCOPE_SPAN_FIX, 8)
    a.label("span_load")
    a.add_reg(10, 8)
    a.movu_b_ind(8, 10)
    a.and_imm8(0x0F, 10)
    a.mov_imm32(RAM_WF_STATE, 8)
    a.mov_b_store_disp8(10, 4, 8)   # save span nibble in [RAM_WF_STATE + 4]

    # Clamp freq_hz to <= 999,999,999 so digit 0 can never exceed '9' (never emits ';')!
    a.mov_imm32(999_999_999, 2)
    a.cmp_reg(2, 11)                # R11 - 999,999,999
    a.bcc_b(0x25, "freq_ok")        # BLEU (<= 999,999,999)
    a.mov_imm_u4(0, 11)
    a.label("freq_ok")

    # Format 416-byte pure printable ASCII `WF...;` frame into DEDICATED RAM_WF_TX_BUF (0x0083C020)!
    a.mov_imm32(RAM_WF_TX_BUF, 7)
    a.mov_imm32(ord("W"), 2)
    a.mov_b_store_postinc(2, 7)
    a.mov_imm32(ord("F"), 2)
    a.mov_b_store_postinc(2, 7)

    # 2 hex digits of the 6-bit seq (pkt[1] & 0x3F -> "00".."3F")
    a.movu_b_disp8(1, 6, 8)
    a.and_imm8(0x3F, 8)
    a.mov_reg(8, 1)
    a.shlr_imm(4, 1)
    a.bsr_a("write_hex_nibble")
    a.mov_reg(8, 1)
    a.and_imm8(0x0F, 1)
    a.bsr_a("write_hex_nibble")

    # 9 decimal digits of MAIN RX Hz (R11)
    a.mov_imm32("pow10_tbl", 8)
    a.mov_imm_u4(9, 9)
    a.label("freq_digit_loop")
    a.mov_l_ind(8, 10)
    a.add_imm_u4(4, 8)
    a.mov_imm32(ord("0"), 2)
    a.label("freq_sub_loop")
    a.cmp_reg(10, 11)
    a.bcc_b(0x23, "freq_digit_done")
    a.sub_reg(10, 11)
    a.add_imm_u4(1, 2)
    a.bcc_b(0x2E, "freq_sub_loop")
    a.label("freq_digit_done")
    a.mov_b_store_postinc(2, 7)
    a.sub_imm_u4(1, 9)
    a.bcc_b(0x21, "freq_digit_loop")

    # 1 hex digit of scope span
    a.mov_imm32(RAM_WF_STATE, 8)
    a.movu_b_disp8(4, 8, 1)
    a.bsr_a("write_hex_nibble")

    # 1 CAT mode ASCII char from stock 0xFFE80378 (clamp R12 < 24)
    a.cmp_imm8(24, 12)
    a.bcc_b(0x23, "mode_ok")
    a.mov_imm_u4(0, 12)
    a.label("mode_ok")
    a.mov_imm32(ADDR_MODE_ASCII_TBL, 8)
    a.add_reg(12, 8)
    a.movu_b_ind(8, 2)
    a.mov_b_store_postinc(2, 7)

    # 400 bins (pkt[2..401] = 0x80 | (raw >> 2), validated above) -> 6-bit printable ASCII
    # 0xFD - w = 0x3E + (63 - (raw >> 2)) = 0x3E + ((255 - raw) >> 2): byte-identical to the
    # previous encoding ('>'..'}', 0x3E..0x7D, zero ';', 100% ASCII/UTF-8).
    a.mov_reg(6, 8)
    a.add_imm_u4(2, 8)              # R8 = &pkt[2]
    a.mov_imm32(400, 9)
    a.label("bin_loop")
    a.movu_b_postinc(8, 2)
    a.mov_imm32(0xFD, 3)
    a.sub_reg(2, 3)                 # 0xFD - w
    a.mov_b_store_postinc(3, 7)
    a.sub_imm_u4(1, 9)
    a.bcc_b(0x21, "bin_loop")

    # Trailing ';' (byte 415)
    a.mov_imm32(ord(";"), 2)
    a.mov_b_store_postinc(2, 7)

    # Mark dedicated WF TX buffer pending (flushed safely by main_cat1_flush_hook when SCI0 idle!)
    a.mov_imm32(RAM_WF_STATE, 7)
    a.mov_b_imm_store_disp8(1, 5, 7)  # wf_tx_pend = 1

    a.label("rx_consume_exit")
    a.mov_imm32(RAM_SCI1_RX_LEN, 7)
    a.mov_w_imm_store(0, 7)
    a.popm(6, 12)
    a.mov_imm_u4(0, 1)              # R1 = 0 -> stock 0xFFED4DA5 exits cleanly
    a.rts()

    a.label("rx_passthrough")
    a.rts()

    # =========================================================================
    # 3. main_cat1_flush_hook (replaces 0xFFF3E52E `SUB #4,R0; MOV.L #0x3F4B0,R14`):
    #    - First, flush any deferred non-blocking 3-byte [0xF3, rate, sum8] on SCI1!
    #    - Stock `cat_stage_reply` (0xFFF3DB90) sets [RAM_CAT1_TX_LEN]=len AND
    #      [RAM_CAT1_TX_PEND]=1 BEFORE CAT1_flush runs! Therefore we MUST check
    #      [RAM_CAT1_TX_LEN] != 0 FIRST (strict stock CAT priority, zero deadlock!).
    #    - Hardware idle check (`[RAM_SCI0_TX_CNT]==0 && (SCI0.SSR & 0x04)!=0 &&
    #      (SCI0.SCR & 0xA4)==0`) guarantees TEI0 has 100% completed!
    #    - Anti-starvation ([C1]): before launching a WF frame, peek shared CAT RX
    #      FIFO head via `0xFFF3DB31`; if a CAT-1 command (port==2, e.g. WF0;/FA;)
    #      is waiting, YIELD so CAT_main_task executes it on THIS EXACT TICK!
    # =========================================================================
    a.label("main_cat1_flush_hook")
    # Non-blocking flush of any deferred [0xF3, rate, sum8] control packet to DISPLAY
    a.bsr_a("wf_try_send_f3")

    # Hardware idle check: SCI0_TX_CNT==0, SSR.TEND==1, and SCR&(TIE|TE|TEIE)==0!
    a.mov_imm32(RAM_SCI0_TX_CNT, 14)
    a.movu_w_ind(14, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_w(0x3B, "flush_busy")
    a.mov_imm32(REG_SCI0_SSR, 14)
    a.movu_b_ind(14, 1)
    a.and_imm8(0x04, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_w(0x3A, "flush_busy")
    a.mov_imm32(REG_SCI0_SCR, 14)
    a.movu_b_ind(14, 1)
    a.and_imm16(0x00A4, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_w(0x3B, "flush_busy")

    # Hardware is idle! Check stock CAT-1 staging buffer FIRST (strict priority!).
    # (Note: stock `0xFFF3DB90` already set [RAM_CAT1_TX_PEND]=1 when staging this!)
    a.mov_imm32(RAM_CAT1_TX_LEN, 14)
    a.movu_w_ind(14, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "flush_check_wf")
    a.bsr_a(ADDR_SCI0_MARK_PEND)    # defensive: ensure [0x00008A16]=1
    a.sub_imm_u4(4, 0)              # original `60 40` (SUB #4, SP)
    a.mov_imm32(RAM_CAT1_TX_LEN, 14)
    a.bra_a(ADDR_CAT1_FLUSH_CONT)

    a.label("flush_check_wf")
    # No stock CAT reply staged: ensure [RAM_CAT1_TX_PEND]==0 before sending WF!
    a.mov_imm32(RAM_CAT1_TX_PEND, 14)
    a.movu_b_ind(14, 1)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x21, "flush_busy")
    a.mov_imm32(RAM_WF_STATE, 5)    # wf_ensure_init already ran inside wf_try_send_f3!
    a.movu_b_disp8(5, 5, 1)         # wf_tx_pend
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "flush_busy")
    # Anti-starvation: if a CAT-1 command (port==2, e.g. WF0; or FA;) is waiting at head
    # of shared CAT RX FIFO 0x0082B658, YIELD so CAT_main_task runs it on THIS tick!
    a.bsr_a(ADDR_CAT_RX_PEEK_PORT)  # returns R1 = port (2=CAT-1, 5=empty); clobbers R1,R14,R15
    a.cmp_imm_u4(2, 1)
    a.bcc_b(0x20, "flush_busy")
    # Flush our dedicated 416-byte RAM_WF_TX_BUF via real SCI0_send (0xFFEA6C85)!
    a.bsr_a(ADDR_SCI0_MARK_PEND)    # [0x00008A16]=1 (cleared in TEI0 ISR after byte 416!)
    a.mov_imm32(RAM_WF_TX_BUF, 1)
    a.mov_imm32(416, 2)
    a.bsr_a(ADDR_SCI0_SEND)         # returns R1 = 0 (MD_OK) or 0x80 (MD_BUSY)
    a.cmp_imm_u4(0, 1)
    a.bcc_b(0x20, "flush_wf_ok")
    a.bsr_a(ADDR_SCI0_CLR_PEND)     # rollback busy flag on unexpected MD_BUSY
    a.rts()
    a.label("flush_wf_ok")
    a.mov_imm32(RAM_WF_STATE, 14)   # reload (do NOT assume R5 survived SCI0_send!)
    a.mov_b_imm_store_disp8(0, 5, 14)  # wf_tx_pend = 0
    a.label("flush_busy")
    a.rts()

    # =========================================================================
    # 4. main_sci1_isr_byte (replaces 0xFFEA2664 `MOV.L #0x3D220,R14`, 6 bytes) in the SCI1
    #    per-byte routine 0xFFEA260E. Reached (sole xref 0xFFEA2630 BEQ.B, plus fall-through
    #    from the stock timer6 resync at 0xFFEA2632..0xFFEA2661) for EVERY received byte, after
    #    the ISR stored it at *[RAM_SCI1_RX_PTR] == &pkt[idx]. Clobbers ONLY R14 and R15 (R15 is
    #    written before it is read on every stock path from 0xFFEA266A to the RTSD).
    #    - idx != 0, pkt[0] == 0xEF and the byte is NOT in 0x80..0xBF: the 0xEF frame is broken
    #      (lost byte, or a new frame/stock packet began). Mirror the stock timer6 resync: move
    #      the byte to the slot start and set idx = 0, then handle it as a first byte.
    #    - idx == 0 and pkt[0] == 0xEF: [RAM_SCI1_RX_TARGET] = 403 and skip the opcode switch.
    #    - Anything else: replay the displaced MOV.L and continue the stock code at 0xFFEA266A.
    #    Stock packets never have pkt[0] == 0xEF, so their handling is unchanged.
    # =========================================================================
    a.label("main_sci1_isr_byte")
    a.mov_imm32(RAM_SCI1_RX_IDX, 14)
    a.movu_w_ind(14, 14)            # R14 = idx
    a.cmp_imm_u4(0, 14)
    a.bcc_b(0x20, "isr_at_start")
    a.mov_imm32(RAM_SCI1_RX_PTR, 15)
    a.mov_l_ind(15, 15)             # R15 = &pkt[idx]
    a.sub_reg(14, 15)               # R15 = &pkt[0]
    a.movu_b_ind(15, 14)            # R14 = pkt[0]
    a.cmp_imm8(SCOPE_UART_OPCODE, 14)
    a.bcc_b(0x21, "isr_replay")     # not inside a 0xEF frame -> stock
    a.mov_imm32(RAM_SCI1_RX_PTR, 14)
    a.mov_l_ind(14, 14)
    a.movu_b_ind(14, 14)            # R14 = new byte
    a.and_imm16(WIRE_SAFE_MASK, 14)
    a.cmp_imm8(WIRE_SAFE_BASE, 14)
    a.bcc_b(0x20, "isr_replay")     # valid 0xEF-frame body byte -> stock length bookkeeping
    a.mov_imm32(RAM_SCI1_RX_PTR, 14)
    a.mov_l_ind(14, 14)
    a.movu_b_ind(14, 14)            # R14 = new byte (reload)
    a.mov_b_store(14, 15)           # pkt[0] = new byte
    a.mov_imm32(RAM_SCI1_RX_PTR, 14)
    a.mov_l_store(15, 14)           # ptr = &pkt[0] (ISR increments ptr and idx on return)
    a.mov_imm32(RAM_SCI1_RX_IDX, 14)
    a.mov_w_imm_store(0, 14)        # idx = 0
    a.label("isr_at_start")
    a.mov_imm32(RAM_SCI1_RX_PTR, 15)
    a.mov_l_ind(15, 15)
    a.movu_b_ind(15, 14)            # R14 = pkt[0]
    a.cmp_imm8(SCOPE_UART_OPCODE, 14)
    a.bcc_b(0x21, "isr_replay")
    a.mov_imm32(RAM_SCI1_RX_TARGET, 14)
    a.mov_w_imm_store(SCOPE_WIRE_LEN, 14)
    a.bra_a(ADDR_SCI1_ISR_DONE)
    a.label("isr_replay")
    a.mov_imm32(RAM_SCI1_RX_IDX, 14)  # displaced `MOV.L #0x3D220, R14`
    a.bra_a(ADDR_SCI1_ISR_IDX_LOAD)

    # =========================================================================
    # 5. main_sci1_len_clamp (replaces 0xFFEA292B `MOV.L #0xA,R2; MOV.L #6,R1`, 4 bytes): the
    #    common tail of the stock length fix-ups (xrefs 0xFFEA284A, 0xFFEA28BB, 0xFFEA28E6 and
    #    the fall-through from 0xFFEA2929). Clamps [RAM_SCI1_RX_TARGET] to the 0x405-byte slot so
    #    a corrupted 0x4F/0x5A/0xF2 length can never overrun into the next slot or the slot
    #    indices at 0x9A2B/0x9A2C. Every legitimate target (<= 0x405, e.g. 406-byte 0xF2 blocks)
    #    is untouched. R14/R15 are dead here (callee 0xFFEA517C takes R1/R2 only).
    # =========================================================================
    a.label("main_sci1_len_clamp")
    a.mov_imm32(RAM_SCI1_RX_TARGET, 14)
    a.movu_w_ind(14, 15)
    a.cmp_imm16(SCI1_SLOT_LEN, 15)
    a.bcc_b(0x25, "len_clamp_ok")   # BLEU
    a.mov_w_imm_store(SCI1_SLOT_LEN, 14)
    a.label("len_clamp_ok")
    a.mov_imm_u4(0xA, 2)            # displaced `MOV.L #0xA, R2`
    a.mov_imm_u4(6, 1)              # displaced `MOV.L #6, R1`
    a.bra_a(ADDR_SCI1_LEN_TAIL_CONT)

    # Helper: write_hex_nibble(R1 = 0..15, R7 = dst_ptr++)
    a.label("write_hex_nibble")
    a.cmp_imm_u4(10, 1)
    a.bcc_b(0x23, "hex_09")
    a.add_imm8(0x37, 1)
    a.bcc_b(0x2E, "hex_emit")
    a.label("hex_09")
    a.add_imm8(0x30, 1)
    a.label("hex_emit")
    a.mov_b_store_postinc(1, 7)
    a.rts()

    while len(a.buf) % 4 != 0:
        a.nop()
    a.label("pow10_tbl")
    for p10 in [100_000_000, 10_000_000, 1_000_000, 100_000, 10_000, 1_000, 100, 10, 1]:
        a.emit(struct.pack("<I", p10))

    cave_bytes = a.finalize()
    if len(cave_bytes) >= 0x1000:
        raise ValueError(f"MAIN cave is {len(cave_bytes)} bytes (limit 0x1000)")

    def hook(addr: int, size: int, target: str, call: bool = False) -> tuple[int, bytes]:
        h = RXAsm(addr)
        (h.bsr_a if call else h.bra_a)(a.labels[target])
        while len(h.buf) < size:
            h.nop()
        return addr, h.finalize()

    # Every byte the patch changes, in one list: the same list yields the declared regions that
    # sfl_tool.check_only_declared_changes() enforces before any SFL is written.
    writes = [
        (ADDR_MAIN_CAVE, cave_bytes),
        hook(ADDR_CAT_NOTFOUND, 9, "main_cat_unknown"),               # F2: was MOV.L #0x14B44,R14; MOV.B #1,[R14]
        hook(ADDR_SCI1_ISR_ENTRY, 6, "main_sci1_isr_byte"),           # F1: was MOV.L #0x3D220,R14
        hook(ADDR_SCI1_LEN_TAIL, 4, "main_sci1_len_clamp"),           # backstop: was MOV.L #0xA,R2; MOV.L #6,R1
        hook(ADDR_SCI1_RX_HOOK, 4, "main_sci1_rx_hook", call=True),   # was BSR.A 0xFFEA6CFA
        hook(ADDR_CAT1_FLUSH_HOOK, 8, "main_cat1_flush_hook"),        # was SUB #4,R0; MOV.L #0x3F4B0,R14
    ]
    regions = apply_writes(patched, MBASE, writes)

    return patched, {"cave_addr": ADDR_MAIN_CAVE, "cave_len": len(cave_bytes), "labels": a.labels,
                     "regions": regions}


class MiniRX65Emu:
    """Strict instruction-level Renesas RX65N interpreter with optional poisoned cold-boot RAM."""

    def __init__(self, flash: bytes, base: int = MBASE, default_ram_byte: int = 0x00):
        self.flash = flash
        self.base = base
        self.default_ram_byte = default_ram_byte
        self.ram: dict[int, int] = {}
        self.r = [0] * 16
        self.pc = 0
        self.Z = self.C = self.S = self.O = 0
        self.hooks: dict[int, callable] = {}

    def rb(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if addr in self.ram:
            return self.ram[addr]
        if self.base <= addr < self.base + len(self.flash):
            return self.flash[addr - self.base]
        return self.default_ram_byte

    def wb(self, addr: int, val: int):
        self.ram[addr & 0xFFFFFFFF] = val & 0xFF

    def rh(self, addr: int) -> int:
        return self.rb(addr) | (self.rb(addr + 1) << 8)

    def wh(self, addr: int, val: int):
        self.wb(addr, val & 0xFF)
        self.wb(addr + 1, (val >> 8) & 0xFF)

    def rw(self, addr: int) -> int:
        return self.rb(addr) | (self.rb(addr + 1) << 8) | (self.rb(addr + 2) << 16) | (self.rb(addr + 3) << 24)

    def ww(self, addr: int, val: int):
        for i in range(4):
            self.wb(addr + i, (val >> (8 * i)) & 0xFF)

    def write_bytes(self, addr: int, data: bytes):
        for i, b in enumerate(data):
            self.wb(addr + i, b)

    def read_bytes(self, addr: int, length: int) -> bytes:
        return bytes(self.rb(addr + i) for i in range(length))

    def push32(self, val: int):
        self.r[0] = (self.r[0] - 4) & 0xFFFFFFFF
        self.ww(self.r[0], val)

    def pop32(self) -> int:
        v = self.rw(self.r[0])
        self.r[0] = (self.r[0] + 4) & 0xFFFFFFFF
        return v

    def set_zs(self, val: int):
        val &= 0xFFFFFFFF
        self.Z = 1 if val == 0 else 0
        self.S = (val >> 31) & 1

    def cmp_vals(self, a: int, b: int):
        a &= 0xFFFFFFFF
        b &= 0xFFFFFFFF
        res = (a - b) & 0xFFFFFFFF
        self.set_zs(res)
        self.C = 1 if a >= b else 0
        self.O = 1 if (((a ^ b) & (a ^ res)) >> 31) else 0

    def cond(self, c: int) -> bool:
        """RX condition codes (Bcc / SCCnd): 0 EQ, 1 NE, 2 GEU, 3 LTU, 4 GTU, 5 LEU, 6 PZ, 7 N,
        8 GE, 9 LT, A GT, B LE, C O, D NO, E always (BRA), F never."""
        return [
            self.Z == 1, self.Z == 0, self.C == 1, self.C == 0,
            self.C == 1 and self.Z == 0, self.C == 0 or self.Z == 1, self.S == 0, self.S == 1,
            self.S == self.O, self.S != self.O, self.Z == 0 and self.S == self.O,
            self.Z == 1 or self.S != self.O, self.O == 1, self.O == 0, True, False,
        ][c]

    @staticmethod
    def sext(v: int, bits: int) -> int:
        v &= (1 << bits) - 1
        return (v - (1 << bits) if v >> (bits - 1) else v) & 0xFFFFFFFF

    def ea(self, ld: int, reg: int, at: int, scale: int) -> tuple[int, int]:
        """Effective address for ld = 0 ([Rn]), 1 (dsp8[Rn]), 2 (dsp16[Rn]); returns (addr, size)."""
        if ld == 0:
            return self.r[reg], 0
        if ld == 1:
            return (self.r[reg] + self.rb(at) * scale) & 0xFFFFFFFF, 1
        if ld == 2:
            return (self.r[reg] + self.rh(at) * scale) & 0xFFFFFFFF, 2
        raise NotImplementedError(f"ld={ld} has no memory operand")

    def ld_sz(self, addr: int, sz: int, signed: bool) -> int:
        if sz == 0:
            v = self.rb(addr)
            return self.sext(v, 8) if signed else v
        if sz == 1:
            v = self.rh(addr)
            return self.sext(v, 16) if signed else v
        return self.rw(addr)

    def st_sz(self, addr: int, sz: int, v: int):
        (self.wb, self.wh, self.ww)[sz](addr, v)

    def run(self, entry: int, sp: int = 0x00001000, max_steps: int = 50000):
        SENTINEL = 0xDEAD0001
        self.r[0] = sp
        self.push32(SENTINEL)
        self.pc = entry
        steps = 0
        while self.pc != SENTINEL:
            steps += 1
            if steps > max_steps:
                raise RuntimeError(f"RX exceeded {max_steps} steps at PC={self.pc:#x}")
            if self.pc in self.hooks:
                self.hooks[self.pc](self)
                continue
            pc = self.pc
            op = self.rb(pc)

            if op == 0x03:
                self.pc = pc + 1
            elif op == 0x02:
                self.pc = self.pop32()
            elif op == 0x67:
                n = self.rb(pc + 1) * 4
                self.r[0] = (self.r[0] + n) & 0xFFFFFFFF
                self.pc = self.pop32()
            elif op == 0x04:
                d = self.rb(pc + 1) | (self.rb(pc + 2) << 8) | (self.rb(pc + 3) << 16)
                if d & 0x800000:
                    d -= 0x1000000
                self.pc = (pc + d) & 0xFFFFFFFF
            elif op == 0x05:
                d = self.rb(pc + 1) | (self.rb(pc + 2) << 8) | (self.rb(pc + 3) << 16)
                if d & 0x800000:
                    d -= 0x1000000
                self.push32((pc + 4) & 0xFFFFFFFF)
                self.pc = (pc + d) & 0xFFFFFFFF
            elif 0x20 <= op <= 0x2E:  # Bcc.B / BRA.B dsp8
                d = struct.unpack("b", bytes([self.rb(pc + 1)]))[0]
                self.pc = (pc + d) & 0xFFFFFFFF if self.cond(op & 0xF) else pc + 2
            elif 0x08 <= op <= 0x1F:  # BRA.S / BEQ.S / BNE.S dsp3
                d = [8, 9, 10, 3, 4, 5, 6, 7][op & 7]
                take = True if op < 0x10 else (self.Z == 1 if op < 0x18 else self.Z == 0)
                self.pc = pc + d if take else pc + 1
            elif op == 0x39:  # BSR.W pcdsp16
                d = struct.unpack("<h", bytes([self.rb(pc + 1), self.rb(pc + 2)]))[0]
                self.push32((pc + 3) & 0xFFFFFFFF)
                self.pc = (pc + d) & 0xFFFFFFFF
            elif op == 0x7F and self.rb(pc + 1) == 0x95:  # RTE
                self.pc = self.pop32()
                self.pop32()  # PSW
            elif op == 0x7F and self.rb(pc + 1) == 0x83:  # SCMPU
                while self.r[3] != 0:
                    t0, t1 = self.rb(self.r[1]), self.rb(self.r[2])
                    self.r[1] = (self.r[1] + 1) & 0xFFFFFFFF
                    self.r[2] = (self.r[2] + 1) & 0xFFFFFFFF
                    self.r[3] -= 1
                    self.cmp_vals(t0, t1)
                    if t0 != t1 or t0 == 0:
                        break
                self.pc = pc + 2
            elif op == 0xFC and self.rb(pc + 1) == 0xDB:  # SCCnd.L Rd
                b2 = self.rb(pc + 2)
                self.r[b2 >> 4] = 1 if self.cond(b2 & 0xF) else 0
                self.pc = pc + 3
            elif op == 0xFD and (self.rb(pc + 1) & 0xE0) == 0xC0:  # SHLL #imm5, Rs, Rd
                b2 = self.rb(pc + 2)
                self.r[b2 & 0xF] = (self.r[b2 >> 4] << (self.rb(pc + 1) & 0x1F)) & 0xFFFFFFFF
                self.set_zs(self.r[b2 & 0xF])
                self.pc = pc + 3
            elif op == 0xFD and self.rb(pc + 1) in (0x38, 0x39):  # MOVU.B/W [Rs+], Rd
                b2 = self.rb(pc + 2)
                sz = self.rb(pc + 1) & 1
                rs = b2 >> 4
                self.r[b2 & 0xF] = self.ld_sz(self.r[rs], sz, False)
                self.r[rs] = (self.r[rs] + (1 << sz)) & 0xFFFFFFFF
                self.pc = pc + 3
            elif 0x80 <= op <= 0xBF:  # MOV/MOVU.size with dsp5[Rn] (Rn = R0..R7)
                b1 = self.rb(pc + 1)
                dsp = ((op & 7) << 2) | (((b1 >> 7) & 1) << 1) | ((b1 >> 3) & 1)
                ra, rb_ = (b1 >> 4) & 7, b1 & 7
                if op >= 0xB0:  # MOVU.B/W dsp5[Rs], Rd
                    sz = (op >> 3) & 1
                    self.r[rb_] = self.ld_sz((self.r[ra] + (dsp << sz)) & 0xFFFFFFFF, sz, False)
                else:
                    sz = (op >> 4) & 3
                    addr = (self.r[ra] + (dsp << sz)) & 0xFFFFFFFF
                    if op & 0x08:  # load (sign-extending for B/W)
                        self.r[rb_] = self.ld_sz(addr, sz, True)
                    else:  # store Rs (low field) to dsp5[Rd] (high field)
                        self.st_sz(addr, sz, self.r[rb_])
                self.pc = pc + 2
            elif op in (0x3C, 0x3D, 0x3E):  # MOV.size #uimm8, dsp5[Rd]
                b1 = self.rb(pc + 1)
                sz = op & 3
                dsp = (((b1 >> 7) & 1) << 4) | (b1 & 0xF)
                self.st_sz((self.r[(b1 >> 4) & 7] + (dsp << sz)) & 0xFFFFFFFF, sz, self.rb(pc + 2))
                self.pc = pc + 3
            elif op in (0x48, 0x49, 0x4A):  # ADD [Rs].UB / dsp[Rs].UB, Rd
                b1 = self.rb(pc + 1)
                addr, n = self.ea(op & 3, b1 >> 4, pc + 2, 1)
                rd = b1 & 0xF
                self.r[rd] = (self.r[rd] + self.rb(addr)) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 2 + n
            elif op in (0x38, 0x3A, 0x3B):
                d = struct.unpack("<h", bytes([self.rb(pc + 1), self.rb(pc + 2)]))[0]
                take = True if op == 0x38 else (self.Z == 1 if op == 0x3A else self.Z == 0)
                self.pc = (pc + d) & 0xFFFFFFFF if take else pc + 3
            elif op == 0x6E:
                b1 = self.rb(pc + 1)
                lo, hi = b1 >> 4, b1 & 0xF
                for reg in range(hi, lo - 1, -1):
                    self.push32(self.r[reg])
                self.pc = pc + 2
            elif op == 0x6F:
                b1 = self.rb(pc + 1)
                lo, hi = b1 >> 4, b1 & 0xF
                for reg in range(lo, hi + 1):
                    self.r[reg] = self.pop32()
                self.pc = pc + 2
            elif op == 0x66:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = b1 >> 4
                self.pc = pc + 2
            elif op == 0xFB:
                b1 = self.rb(pc + 1)
                sub = b1 & 0xF
                rd = b1 >> 4
                if sub == 2:
                    self.r[rd] = self.rw(pc + 2)
                    self.pc = pc + 6
                elif sub in (6, 0xA, 0xE):  # MOV.L #simm8/16/24, Rd
                    n = sub >> 2
                    v = sum(self.rb(pc + 2 + i) << (8 * i) for i in range(n))
                    self.r[rd] = self.sext(v, 8 * n)
                    self.pc = pc + 2 + n
                else:
                    raise NotImplementedError(f"FB {b1:#x} at {pc:#x}")
            elif op == 0xEF:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.r[b1 >> 4]
                self.pc = pc + 2
            elif op == 0x58:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rb(self.r[b1 >> 4])
                self.pc = pc + 2
            elif op == 0x59:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rb(self.r[b1 >> 4] + self.rb(pc + 2))
                self.pc = pc + 3
            elif op == 0x5B:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.r[b1 >> 4] & 0xFF
                self.pc = pc + 2
            elif op == 0x5C:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rh(self.r[b1 >> 4])
                self.pc = pc + 2
            elif op == 0x5D:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rh(self.r[b1 >> 4] + self.rb(pc + 2) * 2)
                self.pc = pc + 3
            elif op == 0xEC:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rw(self.r[b1 >> 4])
                self.pc = pc + 2
            elif op == 0xED:
                b1 = self.rb(pc + 1)
                self.r[b1 & 0xF] = self.rw(self.r[b1 >> 4] + self.rb(pc + 2) * 4)
                self.pc = pc + 3
            elif op == 0xE3:  # MOV.L Rs, [Rd]
                b1 = self.rb(pc + 1)
                self.ww(self.r[b1 >> 4], self.r[b1 & 0xF])
                self.pc = pc + 2
            elif op == 0xE7:
                b1 = self.rb(pc + 1)
                self.ww(self.r[b1 >> 4] + self.rb(pc + 2) * 4, self.r[b1 & 0xF])
                self.pc = pc + 3
            elif op == 0xC3:
                b1 = self.rb(pc + 1)
                self.wb(self.r[b1 >> 4], self.r[b1 & 0xF])
                self.pc = pc + 2
            elif op == 0xC7:
                b1 = self.rb(pc + 1)
                self.wb(self.r[b1 >> 4] + self.rb(pc + 2), self.r[b1 & 0xF])
                self.pc = pc + 3
            elif op == 0xD3:  # MOV.W Rs, [Rd]
                b1 = self.rb(pc + 1)
                self.wh(self.r[b1 >> 4], self.r[b1 & 0xF])
                self.pc = pc + 2
            elif op == 0xDC:  # MOV.W [Rs], Rd (sign-extended)
                b1 = self.rb(pc + 1)
                v = self.rh(self.r[b1 >> 4])
                self.r[b1 & 0xF] = (v - 0x10000) & 0xFFFFFFFF if (v & 0x8000) else v
                self.pc = pc + 2
            elif op == 0xF8:
                b1 = self.rb(pc + 1)
                rd, sz = b1 >> 4, b1 & 0xF
                if sz == 4:
                    self.wb(self.r[rd], self.rb(pc + 2))
                    self.pc = pc + 3
                elif sz == 5:  # MOV.W #simm8, [Rd]
                    v = struct.unpack("b", bytes([self.rb(pc + 2)]))[0] & 0xFFFF
                    self.wh(self.r[rd], v)
                    self.pc = pc + 3
                elif sz == 6:  # MOV.L #simm8, [Rd]
                    v = struct.unpack("b", bytes([self.rb(pc + 2)]))[0] & 0xFFFFFFFF
                    self.ww(self.r[rd], v)
                    self.pc = pc + 3
                elif sz == 9:
                    self.wh(self.r[rd], self.rh(pc + 2))
                    self.pc = pc + 4
                else:
                    raise NotImplementedError(f"F8 {b1:#x} at {pc:#x}")
            elif op == 0xF9:
                b1 = self.rb(pc + 1)
                rd, sz = b1 >> 4, b1 & 0xF
                if sz != 4:
                    raise NotImplementedError(f"F9 {b1:#x} at {pc:#x}")
                self.wb(self.r[rd] + self.rb(pc + 2), self.rb(pc + 3))
                self.pc = pc + 4
            elif op == 0x61:
                b1 = self.rb(pc + 1)
                self.cmp_vals(self.r[b1 & 0xF], b1 >> 4)
                self.pc = pc + 2
            elif op == 0x75:
                b1 = self.rb(pc + 1)
                subop, rd = b1 >> 4, b1 & 0xF
                raw_imm = self.rb(pc + 2)
                simm = struct.unpack("b", bytes([raw_imm]))[0] & 0xFFFFFFFF
                if subop == 5:
                    self.cmp_vals(self.r[rd], raw_imm)
                elif subop == 2:
                    self.r[rd] &= simm
                    self.set_zs(self.r[rd])
                elif subop == 3:
                    self.r[rd] |= simm
                    self.set_zs(self.r[rd])
                else:
                    raise NotImplementedError(f"75 {b1:#x} at {pc:#x}")
                self.pc = pc + 3
            elif op == 0x76:
                b1 = self.rb(pc + 1)
                subop, rd = b1 >> 4, b1 & 0xF
                imm = struct.unpack("<h", bytes([self.rb(pc + 2), self.rb(pc + 3)]))[0] & 0xFFFFFFFF
                if subop == 0:
                    self.cmp_vals(self.r[rd], imm)
                elif subop == 2:
                    self.r[rd] &= imm
                    self.set_zs(self.r[rd])
                elif subop == 3:
                    self.r[rd] |= imm
                    self.set_zs(self.r[rd])
                else:
                    raise NotImplementedError(f"76 {b1:#x} at {pc:#x}")
                self.pc = pc + 4
            elif op == 0x47:
                b1 = self.rb(pc + 1)
                self.cmp_vals(self.r[b1 & 0xF], self.r[b1 >> 4])
                self.pc = pc + 2
            elif op == 0x62:
                b1 = self.rb(pc + 1)
                rd = b1 & 0xF
                self.r[rd] = (self.r[rd] + (b1 >> 4)) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 2
            elif op == 0x71:
                b1 = self.rb(pc + 1)
                rs, rd = b1 >> 4, b1 & 0xF
                imm = struct.unpack("b", bytes([self.rb(pc + 2)]))[0]
                self.r[rd] = (self.r[rs] + imm) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 3
            elif op == 0x4B:
                b1 = self.rb(pc + 1)
                rd = b1 & 0xF
                self.r[rd] = (self.r[rd] + self.r[b1 >> 4]) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 2
            elif op == 0x60:
                b1 = self.rb(pc + 1)
                rd = b1 & 0xF
                self.cmp_vals(self.r[rd], b1 >> 4)
                self.r[rd] = (self.r[rd] - (b1 >> 4)) & 0xFFFFFFFF
                self.pc = pc + 2
            elif op == 0x43:
                b1 = self.rb(pc + 1)
                rs, rd = b1 >> 4, b1 & 0xF
                self.cmp_vals(self.r[rd], self.r[rs])
                self.r[rd] = (self.r[rd] - self.r[rs]) & 0xFFFFFFFF
                self.pc = pc + 2
            elif op in (0x68, 0x69):
                b1 = self.rb(pc + 1)
                imm5 = ((op & 1) << 4) | (b1 >> 4)
                rd = b1 & 0xF
                self.r[rd] = (self.r[rd] >> imm5) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 2
            elif op in (0x6C, 0x6D):  # SHLL #imm5, Rd
                b1 = self.rb(pc + 1)
                imm5 = ((op & 1) << 4) | (b1 >> 4)
                rd = b1 & 0xF
                self.r[rd] = (self.r[rd] << imm5) & 0xFFFFFFFF
                self.set_zs(self.r[rd])
                self.pc = pc + 2
            elif op == 0x06:  # memex ALU: 06 <mi:2 op:4 ld:2> <rs:rd> [dsp]
                b1 = self.rb(pc + 1)
                b2 = self.rb(pc + 2)
                mi, alu, ld = b1 >> 6, (b1 >> 2) & 0xF, b1 & 3
                rs, rd = b2 >> 4, b2 & 0xF
                scale = (1, 2, 4, 2)[mi]
                addr, n = self.ea(ld, rs, pc + 3, scale)
                src = self.ld_sz(addr, (0, 1, 2, 1)[mi], mi in (0, 1))
                if alu == 0:    # SUB
                    self.cmp_vals(self.r[rd], src)
                    self.r[rd] = (self.r[rd] - src) & 0xFFFFFFFF
                elif alu == 1:  # CMP
                    self.cmp_vals(self.r[rd], src)
                elif alu == 2:  # ADD
                    self.r[rd] = (self.r[rd] + src) & 0xFFFFFFFF
                    self.set_zs(self.r[rd])
                elif alu == 4:  # AND
                    self.r[rd] &= src
                    self.set_zs(self.r[rd])
                elif alu == 5:  # OR
                    self.r[rd] |= src
                    self.set_zs(self.r[rd])
                else:
                    raise NotImplementedError(f"06 {b1:#x} at {pc:#x}")
                self.pc = pc + 3 + n
            elif op == 0xFE:  # indexed load e.g. FE C<Rb> <Ri:Rd> = MOVU.B [Ri, Rb], Rd (stock 0xFFEA28BD!)
                b1 = self.rb(pc + 1)
                b2 = self.rb(pc + 2)
                if (b1 >> 4) == 0xC:  # MOVU.B [Ri, Rb], Rd
                    rb = b1 & 0xF
                    ri, rd = b2 >> 4, b2 & 0xF
                    self.r[rd] = self.rb((self.r[ri] + self.r[rb]) & 0xFFFFFFFF)
                    self.pc = pc + 3
                else:
                    raise NotImplementedError(f"FE {b1:#x} at {pc:#x}")
            elif 0xC0 <= op <= 0xEF:  # generic MOV.size src, dst: 11 sz ldd lds
                b1 = self.rb(pc + 1)
                sz, ldd, lds = (op >> 4) & 3, (op >> 2) & 3, op & 3
                if lds == 3 and ldd == 3:  # MOV.size Rs, Rd
                    v = self.r[b1 >> 4]
                    self.r[b1 & 0xF] = v if sz == 2 else self.sext(v, 8 << sz)
                    self.pc = pc + 2
                elif lds == 3:  # store Rs (low field) to dst (high field)
                    addr, n = self.ea(ldd, b1 >> 4, pc + 2, 1 << sz)
                    self.st_sz(addr, sz, self.r[b1 & 0xF])
                    self.pc = pc + 2 + n
                elif ldd == 3:  # load src (high field) to Rd (low field), sign-extending B/W
                    addr, n = self.ea(lds, b1 >> 4, pc + 2, 1 << sz)
                    self.r[b1 & 0xF] = self.ld_sz(addr, sz, True)
                    self.pc = pc + 2 + n
                else:  # memory to memory: src dsp first, then dst dsp
                    saddr, ns = self.ea(lds, b1 >> 4, pc + 2, 1 << sz)
                    daddr, nd = self.ea(ldd, b1 & 0xF, pc + 2 + ns, 1 << sz)
                    self.st_sz(daddr, sz, self.ld_sz(saddr, sz, False))
                    self.pc = pc + 2 + ns + nd
            else:
                raise NotImplementedError(f"Unhandled RX opcode {op:#04x} at {pc:#x}")
        return steps


def patch_main_srec(orig_srec: bytes, orig_flash: bytes, patched_flash: bytes, cave_addr: int, cave_len: int) -> bytes:
    """Emit strictly monotonic, 16-byte aligned Motorola S3 records with valid checksums.

    Raises ValueError if the cave overlaps a stock S3 record, or if any byte that differs between
    `orig_flash` and `patched_flash` is neither covered by a stock S3 record nor inside the cave
    (such a byte would otherwise be silently dropped from the SFL).
    """
    lines = orig_srec.splitlines(keepends=True)
    cave_end = cave_addr + cave_len
    covered = bytearray(MSIZE)
    for ln in lines:
        if ln.startswith(b"S3"):
            raw = bytes.fromhex(ln[2:].strip().decode("ascii"))
            addr = struct.unpack(">I", raw[1:5])[0]
            end = addr + len(raw) - 6
            if addr < cave_end and cave_addr < end:
                raise ValueError(f"MAIN cave {cave_addr:#x}..{cave_end:#x} overlaps stock S3 record at {addr:#x}")
            lo, hi = max(addr, MBASE), min(end, MBASE + MSIZE)
            if lo < hi:
                covered[lo - MBASE : hi - MBASE] = b"\x01" * (hi - lo)
    for off in range(MSIZE):
        if patched_flash[off] != orig_flash[off] and not covered[off] and not (cave_addr <= MBASE + off < cave_end):
            raise ValueError(f"patched MAIN byte at {MBASE + off:#x} is outside every stock S3 record and the cave")

    out = []
    cave_inserted = False

    def emit_cave_lines() -> list[bytes]:
        res = []
        for addr in range(cave_addr, cave_end, 16):
            chunk = patched_flash[addr - MBASE : min(addr + 16, cave_end) - MBASE]
            body = bytes([len(chunk) + 5]) + struct.pack(">I", addr) + chunk
            ck = (~sum(body)) & 0xFF
            res.append(b"S3" + (body + bytes([ck])).hex().upper().encode("ascii") + b"\r\n")
        return res

    for ln in lines:
        if ln.startswith(b"S3"):
            raw = bytes.fromhex(ln[2:].strip().decode("ascii"))
            addr = struct.unpack(">I", raw[1:5])[0]
            data_len = len(raw) - 6
            # Insert cave strictly in ascending address order before first S3 > cave_addr!
            if not cave_inserted and addr > cave_addr:
                out.extend(emit_cave_lines())
                cave_inserted = True
            if MBASE <= addr < MBASE + MSIZE:
                off = addr - MBASE
                new_data = patched_flash[off : off + data_len]
                if new_data != orig_flash[off : off + data_len]:
                    body = bytes([data_len + 5]) + struct.pack(">I", addr) + new_data
                    ck = (~sum(body)) & 0xFF
                    eol = b"\r\n" if ln.endswith(b"\r\n") else b"\n"
                    ln = b"S3" + (body + bytes([ck])).hex().upper().encode("ascii") + eol
        elif ln.startswith(b"S7") and not cave_inserted:
            out.extend(emit_cave_lines())
            cave_inserted = True
        out.append(ln)
    return b"".join(out)


CAT_FRAME_SP = 0x00001000  # emulator SP for CAT_main_task: frame base R0 = SP - 4 (sentinel slot)
SCI1_ISR_SP = 0x00002000
SCI0_REGS_4800 = {REG_SCI0_SMR: 0x01, REG_SCI0_BRR: 0xC2, REG_SCI0_SEMR: 0x10}   # stock table 0xFFE80074
SCI0_REGS_38400 = {REG_SCI0_SMR: 0x00, REG_SCI0_BRR: 0xC2, REG_SCI0_SEMR: 0x50}


def set_sci0_baud(emu: "MiniRX65Emu", regs: dict[int, int]):
    for addr, val in regs.items():
        emu.wb(addr, val)
    emu.wb(REG_SCI0_MDDR, 0xFF)


def cat_dispatch(emu: "MiniRX65Emu", cmd: bytes) -> list[tuple]:
    """Run the REAL CAT_main_task dispatcher (0xFFEA9327 .. 0xFFEA943C) for one CAT-1 command.

    Struct 0x00800EDC: +0 length word (counts the ';'), +8 ASCII. Frame (set up by the prologue at
    0xFFEA9250): 16[R0] = port 2 (CAT-1), 7[R0] = 0 (`?;` not suppressed), 12[R0] = 0xFF. Stock handlers and the send routines are stubbed and recorded:
    ("prim", idx, len) / ("sp",) / ("sec", idx, len) / ("err",) for `?;` / ("reply", port, bytes).
    """
    events: list[tuple] = []
    struct_addr = 0x00800EDC
    emu.write_bytes(struct_addr, struct.pack("<H", len(cmd)) + b"\x00" * 6 + cmd + b"\x00")
    emu.wb(RAM_CAT_ERR_FLAG, 0)
    emu.wh(RAM_CAT_RESP_LEN, 0)
    frame = CAT_FRAME_SP - 4
    emu.ww(frame + 16, 2)
    emu.wb(frame + 7, 0)       # as the prologue at 0xFFEA9253 leaves it
    emu.wb(frame + 12, 0xFF)   # "no match" index, as set by the prologue at 0xFFEA925F

    def ret(e):
        e.pc = e.pop32()

    def prim(e):
        events.append(("prim", e.r[2], e.r[3]))
        ret(e)

    def sp_(e):
        events.append(("sp",))
        ret(e)

    def sec(e):
        events.append(("sec", e.r[2], e.r[3]))
        ret(e)

    def err(e):
        events.append(("err",))
        ret(e)

    def reply(e):
        events.append(("reply", e.r[1], e.read_bytes(e.r[2], e.r[3])))
        e.wh(RAM_CAT_RESP_LEN, 0)
        ret(e)

    stubs = {
        ADDR_CAT_PRIM_HANDLER: prim,
        ADDR_CAT_SP_HANDLER: sp_,
        ADDR_CAT_SEC_HANDLER: sec,
        ADDR_CAT_SEND_ERR: err,
        ADDR_CAT_SEND_REPLY: reply,
        ADDR_CAT_JOIN_END: lambda e: setattr(e, "pc", 0xDEAD0001),
    }
    saved = {a: emu.hooks.get(a) for a in stubs}
    emu.hooks.update(stubs)
    try:
        emu.run(ADDR_CAT_SCAN, sp=CAT_FRAME_SP)
    finally:
        for a, h in saved.items():
            if h is None:
                emu.hooks.pop(a, None)
            else:
                emu.hooks[a] = h
    return events


def dg_dp_match(emu: "MiniRX65Emu", cmd: bytes) -> int:
    """Run the REAL DG sub-command matcher 0xFFEAF9EA (R1 = ASCII command, R2 = length) and return
    how many times it reached the `DGDP;` action 0xFFEB7EFE (stubbed)."""
    hits = [0]

    def action(e):
        hits[0] += 1
        e.pc = e.pop32()

    buf = 0x00800EDC + 8
    emu.write_bytes(buf, cmd + b"\x00")
    emu.hooks[ADDR_CAT_DG_DP_ACTION] = action
    try:
        emu.r[1], emu.r[2] = buf, len(cmd)
        emu.run(ADDR_CAT_DG_DP_MATCH, sp=CAT_FRAME_SP)
    finally:
        emu.hooks.pop(ADDR_CAT_DG_DP_ACTION, None)
    return hits[0]


def sci1_feed(emu: "MiniRX65Emu", data: bytes, gap_before: frozenset = frozenset(), reset: bool = True) -> dict:
    """Feed `data` byte by byte through the REAL SCI1 RXI ISR 0xFFEA2531 (and 0xFFEA260E).

    Completion stubs model the 4 x 0x405-byte slot ring at 0x8A17: 0xFFEA6DCF records the packet,
    0xFFEA6D31 returns the next slot, 0xFFEA241C resets idx = 0, target = R2, ptr = R1. The
    inter-byte timer (0xFFEA51F5) reports "expired" only before the indices in `gap_before`.
    Returns {"packets": [...], "overflow": n} where overflow counts bytes stored outside the slot.
    """
    st = emu.__dict__.setdefault("_sci1", {"slot": 0})
    if reset:
        st["slot"] = 0
        emu.wh(RAM_SCI1_RX_IDX, 0)
        emu.wh(RAM_SCI1_RX_TARGET, 0x204)
        emu.ww(RAM_SCI1_RX_PTR, SCI1_SLOT_BASE)
    out = {"packets": [], "overflow": 0}
    cur = {"i": 0}

    def ret(e):
        e.pc = e.pop32()

    def timer_expired(e):
        e.r[1] = 1 if cur["i"] in gap_before else 0
        ret(e)

    def pkt_len(e):
        base = SCI1_SLOT_BASE + st["slot"] * SCI1_SLOT_LEN
        if e.rw(RAM_SCI1_RX_PTR) - e.r[1] != base:
            raise AssertionError("SCI1 packet does not start at its slot base")
        out["packets"].append(e.read_bytes(base, e.r[1]))
        ret(e)

    def slot_next(e):
        st["slot"] = (st["slot"] + 1) % 4
        e.r[1] = SCI1_SLOT_BASE + st["slot"] * SCI1_SLOT_LEN
        ret(e)

    def rx_reset(e):
        e.wh(RAM_SCI1_RX_IDX, 0)
        e.wh(RAM_SCI1_RX_TARGET, e.r[2])
        e.ww(RAM_SCI1_RX_PTR, e.r[1])
        e.r[1] = 0
        ret(e)

    def rx_disabled(e):
        raise AssertionError("SCI1 RX ISR reached the RX-disable path (target <= idx)")

    stubs = {
        ADDR_SCI1_TIMER_EXPIRED: timer_expired,
        ADDR_SCI1_TIMER_RESTART: ret,
        ADDR_SCI1_PKT_LEN: pkt_len,
        ADDR_SCI1_SLOT_NEXT: slot_next,
        ADDR_SCI1_RX_RESET: rx_reset,
        ADDR_SCI1_RX_DISABLE: rx_disabled,
    }
    saved = {a: emu.hooks.get(a) for a in stubs}
    emu.hooks.update(stubs)
    try:
        for i, b in enumerate(data):
            cur["i"] = i
            base = SCI1_SLOT_BASE + st["slot"] * SCI1_SLOT_LEN
            if not (base <= emu.rw(RAM_SCI1_RX_PTR) < base + SCI1_SLOT_LEN):
                out["overflow"] += 1
            emu.wb(REG_SCI1_RDR, b)
            emu.run(ADDR_SCI1_RXI_ISR, sp=SCI1_ISR_SP)
    finally:
        for a, h in saved.items():
            if h is None:
                emu.hooks.pop(a, None)
            else:
                emu.hooks[a] = h
    out["state"] = (emu.rh(RAM_SCI1_RX_IDX), emu.rh(RAM_SCI1_RX_TARGET), emu.rw(RAM_SCI1_RX_PTR), st["slot"])
    return out


def main():
    if not __debug__:
        # The self-tests use assert (some with side effects); -O would skip them and report a false PASS.
        sys.exit("error: run without -O; the verification steps rely on assert and would be skipped")
    import argparse
    ap = argparse.ArgumentParser(description="FTX-1 MAIN V01.13 + DISPLAY V01.10 Path-A dual-CPU patcher & self-test")
    ap.add_argument("--main", default=None, help="Path to stock FTX-1_MAIN_V0113.SFL")
    ap.add_argument("--display", default=None, help="Path to stock FTX-1_DISPLAY_V0110.SFL")
    ap.add_argument("--emit", "--emit-dir", dest="emit_dir", default=None, help="Output directory for verified patched SFL pair")
    args = ap.parse_args()
    main_path = args.main or ("firmware/FTX-1_MAIN_V0113.SFL" if os.path.exists("firmware/FTX-1_MAIN_V0113.SFL") else "ftx1/firmware/FTX-1_MAIN_V0113.SFL")
    disp_path = args.display or ("firmware/FTX-1_DISPLAY_V0110.SFL" if os.path.exists("firmware/FTX-1_DISPLAY_V0110.SFL") else "ftx1/firmware/FTX-1_DISPLAY_V0110.SFL")
    with open(main_path, "rb") as f:
        main_sfl = f.read()
    with open(disp_path, "rb") as f:
        disp_sfl = f.read()
    key = recover_key_from_main_sfl(main_sfl)

    main_hdr, main_srec = decode_sfl(main_sfl, key)
    disp_hdr, disp_bin = decode_sfl(disp_sfl, key)

    main_flash = bytearray(b"\xFF" * MSIZE)
    for ln in main_srec.splitlines():
        if ln.startswith(b"S3"):
            raw = bytes.fromhex(ln[2:].decode("ascii"))
            addr = struct.unpack(">I", raw[1:5])[0]
            data = raw[5:-1]
            if MBASE <= addr < MBASE + MSIZE:
                main_flash[addr - MBASE : addr - MBASE + len(data)] = data

    patched_disp, dmeta = build_display_patch(disp_bin)
    patched_main, mmeta = build_main_patch(bytes(main_flash))
    print("=== Assembled Hardened Path-A Dual-CPU Firmware Patches ===")
    print(f"  DISPLAY V01.10 cave @ {dmeta['cave_addr']:#010x}: {dmeta['cave_len']} / "
          f"{DISP_CAVE_END - dmeta['cave_addr']} B used")
    print(f"  MAIN    V01.13 cave @ {mmeta['cave_addr']:#010x}: {mmeta['cave_len']} / 491838 B used")
    print("  MAIN declared regions:    " + ", ".join(f"[{lo:#010x},{hi:#010x})" for lo, hi in mmeta["regions"]))
    print("  DISPLAY declared regions: " + ", ".join(f"[{lo:#010x},{hi:#010x})" for lo, hi in dmeta["regions"]))

    # Verify S-record checksums AND strict monotonic ascending addresses (explicit raises: -O safe)
    patched_main_srec = patch_main_srec(
        main_srec, bytes(main_flash), bytes(patched_main), mmeta["cave_addr"], mmeta["cave_len"]
    )
    prev_addr = -1
    for ln in patched_main_srec.splitlines():
        if not ln:
            continue
        rb = bytes.fromhex(ln[2:].decode("ascii"))
        if (sum(rb) & 0xFF) != 0xFF:
            raise ValueError(f"Bad SREC checksum: {ln!r}")
        if ln.startswith(b"S3"):
            addr = struct.unpack(">I", rb[1:5])[0]
            if addr <= prev_addr:
                raise ValueError(f"Non-monotonic S3 address: {addr:#x} <= {prev_addr:#x}")
            prev_addr = addr
    # Only the declared regions (derived from the same `writes` lists the patchers apply) may differ.
    check_only_declared_changes(main_srec, patched_main_srec, mmeta["regions"], kind="MC")
    check_only_declared_changes(disp_bin, bytes(patched_disp), dmeta["regions"], kind="PC")
    patched_main_sfl = encode_sfl(main_hdr, patched_main_srec, key)
    print(f"  Patched MAIN SFL size={len(patched_main_sfl)} B, 0 bad checksums, 100% monotonic S3 order, "
          f"MC+PC changes confined to declared regions.")

    # =========================================================================
    # FULL DUAL-CPU LOOPBACK + CONCURRENCY + COLD-BOOT POISON VERIFICATION!
    # =========================================================================
    # Poison ALL uninitialized RAM with 0xA5 on BOTH CPUs to prove cold-boot safety!
    rx = MiniRX65Emu(bytes(patched_main), MBASE, default_ram_byte=0xA5)
    arm = MiniARMv7Emu(bytes(patched_disp), DBASE, default_ram_byte=0xA5)

    demo_800 = disp_bin[ADDR_DEMO_TRACE_800 - DBASE : ADDR_DEMO_TRACE_800 - DBASE + 800]
    arm.write_bytes(DISP_SCOPE_VISIBLE, demo_800)

    main_to_disp_wire: list[bytes] = []
    disp_enqueued: list = []
    disp_to_main_wire: list[bytes] = []
    sci0_wire_tx: list[bytes] = []

    # --- ARM DISPLAY non-blocking uITRON kernel stubs (zero blocking calls!) ---
    disp_st = install_display_nonblock_stubs(arm, disp_enqueued)

    def drain_disp_mbx():
        while disp_enqueued:
            _tag, _wlen, wire = disp_enqueued.pop(0)
            disp_to_main_wire.append(wire)

    # --- RX MAIN stubs + REAL stock SCI0_MARK_PEND (0xFFEA6C6C) & SCI1_RX_F2 length check! ---
    sci1_tx_state = {"ready": False, "drain_polls": 0}
    cat_rx_head_port = [5]  # 5 = shared CAT RX FIFO empty; 2 = CAT-1 cmd waiting at head!

    def rx_sci1_tx_ready(e):
        if sci1_tx_state["drain_polls"] > 0:
            sci1_tx_state["drain_polls"] -= 1
            e.r[1] = 0
            if sci1_tx_state["drain_polls"] == 0:
                e.wh(RAM_SCI1_TX_CNT, 0)
        else:
            e.r[1] = 1 if sci1_tx_state["ready"] else 0
        e.pc = e.pop32()

    def rx_sci1_send(e):
        assert sci1_tx_state["ready"] and e.rh(RAM_SCI1_TX_CNT) == 0, "SCI1_send called while busy!"
        main_to_disp_wire.append(e.read_bytes(e.r[1], e.r[2]))
        # Simulate 3 bytes shifting out over 2 post-send polls (~87 us @ 345.6k)
        e.wh(RAM_SCI1_TX_CNT, e.r[2])
        sci1_tx_state["drain_polls"] = 2
        e.r[1] = 0  # MD_OK
        e.pc = e.pop32()

    RX_SCI1_SLOT_BUF = 0x00008A17

    def rx_sci1_pop(e):
        pkt = disp_to_main_wire.pop(0)
        e.write_bytes(RX_SCI1_SLOT_BUF, pkt)
        e.wh(RAM_SCI1_RX_LEN, len(pkt))
        e.r[1] = RX_SCI1_SLOT_BUF
        e.pc = e.pop32()

    def rx_sci0_send(e):
        sci0_wire_tx.append(e.read_bytes(e.r[1], e.r[2]))
        # Simulate async SCI0 TX now in flight + MD_OK (0) return value!
        e.wh(RAM_SCI0_TX_CNT, e.r[2])
        e.wb(REG_SCI0_SSR, 0x00)  # TEND = 0 while shifting out!
        e.wb(REG_SCI0_SCR, 0xA4)  # TIE|TE|TEIE active while shifting out!
        e.r[1] = 0                # MD_OK
        e.pc = e.pop32()

    def rx_cat_peek_port(e):
        e.r[1] = cat_rx_head_port[0]
        e.pc = e.pop32()

    rx.hooks[ADDR_SCI1_TX_READY] = rx_sci1_tx_ready
    rx.hooks[ADDR_SCI1_SEND] = rx_sci1_send
    rx.hooks[ADDR_SCI1_POP_RX] = rx_sci1_pop
    rx.hooks[ADDR_SCI0_SEND] = rx_sci0_send
    rx.hooks[ADDR_CAT_RX_PEEK_PORT] = rx_cat_peek_port
    rx.hooks[ADDR_GET_VFO_HANDLE] = lambda e: (
        assert_eq(e.r[1], 4, "Expected MAIN VFO side 4"),
        e.r.__setitem__(1, 0),
        setattr(e, "pc", e.pop32()),
    )
    rx.hooks[ADDR_GET_RX_FREQ] = lambda e: (
        assert_eq(e.r[1], 0, "Expected MAIN VFO handle 0"),
        e.r.__setitem__(1, 14_074_000),
        setattr(e, "pc", e.pop32()),
    )
    rx.hooks[ADDR_GET_VFO_MODE] = lambda e: (
        assert_eq(e.r[1], 0, "Expected MAIN VFO handle 0"),
        e.r.__setitem__(1, 1),  # internal 1 -> stock table 0xFFE80378[1] = '2' (CAT USB!)
        setattr(e, "pc", e.pop32()),
    )
    rx.hooks[ADDR_GET_BAND_IDX] = lambda e: (
        assert_eq(e.r[1], 14_074_000, "GET_BAND_IDX must receive 32-bit Hz!"),
        e.r.__setitem__(1, 5),  # 20m band index = 5
        setattr(e, "pc", e.pop32()),
    )

    # Initialize stock .bss variables (NOT RAM_WF_STATE — leave RAM_WF_STATE poisoned with 0xA5!)
    rx.wh(RAM_SCI1_TX_CNT, 0)
    rx.wh(RAM_SCI0_TX_CNT, 0)
    rx.wh(RAM_CAT1_TX_LEN, 0)
    rx.wb(RAM_CAT1_TX_PEND, 0)
    rx.wb(REG_SCI0_SSR, 0x04)  # TEND = 1 (idle)
    rx.wb(REG_SCI0_SCR, 0x00)  # TIE|TE|TEIE = 0 (TEI0 completed)
    rx.wb(RAM_SCOPE_MODE_SEL, 0)
    rx.wb(RAM_SCOPE_SPAN_CTR + 5, 6)  # 20m span = 6 (100 kHz)
    rx.wb(RAM_TX_STATE, 0)

    def sci0_finish_tei0():
        rx.wh(RAM_SCI0_TX_CNT, 0)
        rx.wb(RAM_CAT1_TX_PEND, 0)
        rx.wb(REG_SCI0_SSR, 0x04)
        rx.wb(REG_SCI0_SCR, 0x00)

    stock_rx = MiniRX65Emu(bytes(main_flash), MBASE, default_ram_byte=0xA5)
    set_sci0_baud(rx, SCI0_REGS_38400)
    set_sci0_baud(stock_rx, SCI0_REGS_38400)

    def invoke_cat_wf(cmd_bytes: bytes) -> list[tuple]:
        return cat_dispatch(rx, cmd_bytes)

    # STEP 1: Cold-boot `WF;` read on 0xA5-poisoned SRAM MUST return `WF0;` (NOT `WF<garbage>;`)!
    ev = invoke_cat_wf(b"WF;")
    assert ev == [("reply", 2, b"WF0;")], ev
    print("  [PASS] Step 1: Cold-boot 0xA5-poisoned SRAM -> `WF;` (real dispatcher, not-found path) replied `WF0;`.")

    # STEP 2 (F2): the REAL dispatcher on the stock and the patched image gives identical outcomes for
    # every primary (105) and secondary (11) table name, lower-case variants and unknown commands;
    # only `WF` differs. `ZQ;` still gets `?;`.
    prim_names = [bytes(main_flash[0x288 + 2 * i : 0x28A + 2 * i]) for i in range(0x69)]
    sec_names = [bytes(main_flash[0x35C + 2 * i : 0x35E + 2 * i]) for i in range(11)]
    probes = []
    for nm in prim_names + sec_names + [b"DP", b"ZQ", b"WG", b"VF", b"W?", b"\x00F", b"DG"]:
        for body in (nm, nm.lower()):
            probes += [body + b";", body + b"1;", body + b"DP;"]
    stock_wf = rx_wf = None
    n_same = 0
    for cmd in probes:
        es, ep = cat_dispatch(stock_rx, cmd), cat_dispatch(rx, cmd)
        if cmd[:2].upper() == b"WF":
            continue
        assert es == ep, f"F2 dispatch parity broken for {cmd!r}: stock {es} patched {ep}"
        n_same += 1
    assert cat_dispatch(rx, b"ZQ;") == [("err",)] and cat_dispatch(stock_rx, b"WF;") == [("err",)]
    assert cat_dispatch(rx, b"wf;") == [("reply", 2, b"WF0;")]
    assert cat_dispatch(rx, b"FA;") == cat_dispatch(stock_rx, b"FA;") == [("prim", prim_names.index(b"FA"), 3)]
    assert b"WF" not in prim_names + sec_names and main_flash[0x35A:0x35C] == patched_main[0x35A:0x35C] == b"DP"
    assert main_flash[0x2938E] == patched_main[0x2938E] == 0x69
    for cmd, want in ((b"DGDP;", 1), (b"DGWF;", 0), (b"DGDX;", 0), (b"DGDP0;", 0)):
        assert dg_dp_match(stock_rx, cmd) == dg_dp_match(rx, cmd) == want, cmd
    print(f"  [PASS] Step 2: F2 dispatch parity: {n_same} stock/unknown commands identical on stock vs patched "
          f"(DP @0xFFE8035A and bound 0x69 @0xFFEA938E stock; real DG matcher 0xFFEAF9EA: `DGDP;` -> DP action, "
          f"`DGWF;` -> none, on both; `ZQ;` -> `?;`; `WF;`/`wf;` -> `WF0;`).")

    # STEP 2b (F3): at 4800 baud `WF2;` gets `?;` and does not enable streaming; `WF0;`/`WF;` work.
    set_sci0_baud(rx, SCI0_REGS_4800)
    assert invoke_cat_wf(b"WF2;") == [("err",)] and rx.rb(RAM_WF_STATE) == 0
    assert invoke_cat_wf(b"WF9;") == [("err",)] and rx.rb(RAM_WF_STATE) == 0
    assert invoke_cat_wf(b"WF0;") == [] and rx.rb(RAM_WF_STATE) == 0
    assert invoke_cat_wf(b"WF;") == [("reply", 2, b"WF0;")]
    set_sci0_baud(rx, SCI0_REGS_38400)
    print("  [PASS] Step 2b: F3 gate @4800 (SMR=01 SEMR=10 BRR=C2): `WF2;`/`WF9;` -> `?;`, rate stays 0; "
          "`WF0;` accepted, `WF;` -> `WF0;`.")

    # STEP 3: `WF2;` @38400 (SMR=00 SEMR=50 BRR=C2) while SCI1 is BUSY returns immediately with NO `?;`
    #         (non-blocking `wf_f3_pend=1`), then CAT1_flush fires [0xF3, 0x02, 0xF5] and drains it.
    sci1_tx_state["ready"] = False
    assert invoke_cat_wf(b"WF2;") == []
    assert rx.rb(RAM_CAT_ERR_FLAG) == 0 and rx.rb(RAM_WF_STATE + 6) == 1 and len(main_to_disp_wire) == 0
    # Tick while SCI1 still busy -> stays deferred
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert rx.rb(RAM_WF_STATE + 6) == 1 and len(main_to_disp_wire) == 0
    # SCI1 becomes idle -> CAT1_flush fires [0xF3, 0x02, 0xF5] AND drains all 3 bytes post-send!
    sci1_tx_state["ready"] = True
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert rx.rb(RAM_WF_STATE + 6) == 0 and sci1_tx_state["drain_polls"] == 0 and rx.rh(RAM_SCI1_TX_CNT) == 0
    assert main_to_disp_wire == [bytes([0xF3, 0x02, 0xF5])]
    assert invoke_cat_wf(b"WF;") == [("reply", 2, b"WF2;")]
    print("  [PASS] Step 3: Non-blocking `WF2;` @38400 deferred during busy SCI1 (no `?;`), auto-flushed & drained [0xF3, 0x02, 0xF5].")

    # STEP 4: Feed `[0xF3, 0x02, 0xF5]` to 0xA5-poisoned ARM DISPLAY -> enables rate_div=2
    f3_pkt = main_to_disp_wire.pop(0)
    arm.write_bytes(0x60901000, f3_pkt)
    arm.ww(0x60902000, 0xCAFEBABE)
    arm.r[0], arm.r[1], arm.r[2], arm.r[3] = 0, 0x60901000, 3, 0x60902000
    arm.run_call(DISP_RX_PARSE)
    assert arm.r[0] == 3 and arm.rw(0x60902000) == 0
    print("  [PASS] Step 4: ARM DISPLAY accepted [0xF3, 0x02, 0xF5], initialized magic, enabled rate=2.")

    # STEP 5 (F1): ARM DISPLAY emits a 403-byte `0xEF` frame; feed byte streams through the REAL
    #         SCI1 RXI ISR (0xFFEA2531 -> 0xFFEA260E -> hook 0xFFEA2664 / clamp 0xFFEA292B).
    arm.ww(DISP_RSPI2_STATS + 0x18, 1)
    arm.run_call(DISP_CAVE_START)
    drain_disp_mbx()
    assert len(disp_to_main_wire) == 0
    arm.ww(DISP_RSPI2_STATS + 0x18, 2)
    arm.run_call(DISP_CAVE_START)
    drain_disp_mbx()
    assert len(disp_to_main_wire) == 1 and not disp_st["sem_held"] and not disp_st["mtx_held"]
    ef_wire = disp_to_main_wire[0]
    assert len(ef_wire) == SCOPE_WIRE_LEN and ef_wire[0] == SCOPE_UART_OPCODE
    assert all((b & WIRE_SAFE_MASK) == WIRE_SAFE_BASE for b in ef_wire[1:])

    stock_pkt = bytes([0xE4, 0x01, 0x02, 0x03, 0x04])  # fixed-length stock opcode (5 B)
    r = sci1_feed(rx, ef_wire)
    assert r["packets"] == [ef_wire] and r["overflow"] == 0
    r = sci1_feed(rx, bytes([0x99]) + ef_wire)
    assert r["packets"] == [ef_wire] and r["overflow"] == 0, "unknown byte must be dropped by the stock unwind"
    for cut in (1, 2, 200, 401, 402):
        broken = ef_wire[:cut] + ef_wire[cut + 1 :]
        r = sci1_feed(rx, broken + ef_wire + stock_pkt)
        assert r["packets"] == [ef_wire, stock_pkt] and r["overflow"] == 0, (cut, r)
    r = sci1_feed(rx, bytes([0xEF]) + stock_pkt + ef_wire)
    assert r["packets"] == [stock_pkt, ef_wire] and r["overflow"] == 0
    r = sci1_feed(rx, ef_wire[:150] + stock_pkt)
    assert r["packets"] == [stock_pkt] and r["overflow"] == 0
    # Length clamp backstop: 0x5A with LE16 0x1000 -> stock target 0x1004 (overflows the 0x405 slot)
    huge = bytes([0x5A, 0x00, 0x10]) + bytes(range(256)) * 5
    rs_, rp_ = sci1_feed(stock_rx, huge), sci1_feed(rx, huge)
    assert rs_["overflow"] > 0 and rp_["overflow"] == 0 and len(rp_["packets"][0]) == SCI1_SLOT_LEN
    # Legit 0xF2 406-byte block and a 0x5A packet of exactly 0x405 bytes are untouched (both images)
    f2 = bytearray([0xF2, 0x57, 0x00, 0x91, 0x01] + [0x00] * 400)
    f2.append(sum(f2) & 0xFF)
    a5 = bytes([0x5A, 0x01, 0x04]) + bytes(0x405 - 3)
    for stream in (bytes(f2), a5, bytes(f2) + a5 + stock_pkt):
        rs_, rp_ = sci1_feed(stock_rx, stream), sci1_feed(rx, stream)
        assert rs_ == rp_ and rp_["overflow"] == 0, (rs_["packets"], rp_["packets"])
    assert len(sci1_feed(rx, a5)["packets"][0]) == 0x405
    # Byte-level parity for every first byte except 0xEF, with and without an inter-byte timeout.
    tail = bytes([0x01, 0x00, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44]) + stock_pkt
    for b0 in range(256):
        if b0 == SCOPE_UART_OPCODE:
            continue
        for gaps in (frozenset(), frozenset({3})):
            stream = bytes([b0]) + tail
            rs_, rp_ = sci1_feed(stock_rx, stream, gaps), sci1_feed(rx, stream, gaps)
            assert rs_ == rp_, (b0, gaps, rs_, rp_)
    print("  [PASS] Step 5: real SCI1 ISR: 0xEF frame intact; lost byte at 1/2/200/401/402 -> next frame AND "
          "following stock packet intact, 0 overflow; stray 0xEF costs nothing; clamp stops 0x5A/0x1004 "
          "overflow (stock overflows); 0xF2 406 B / 0x405 B / 255 first bytes x {no gap, gap} identical to stock.")

    # STEP 6: Stock `0xF2` fwupdate packet (EVEN block 0x57, len 406, valid checksum, WHILE wf_rate==2!)
    #         MUST pass through 100% untouched — ZERO 0xF2 namespace collision!
    f2_collision_probe = bytearray([0xF2, 0x57, 0x00, 0x91, 0x01] + [0x00] * 400)
    f2_collision_probe.append(sum(f2_collision_probe) & 0xFF)
    disp_to_main_wire.insert(0, bytes(f2_collision_probe))
    rx.run(mmeta["labels"]["main_sci1_rx_hook"])
    assert rx.r[1] == RX_SCI1_SLOT_BUF and rx.rh(RAM_SCI1_RX_LEN) == 406
    print("  [PASS] Step 6: Stock 0xF2 block 0x57 (406 B) passed through 100% untouched EVEN WHILE wf_rate==2!")

    # STEP 7: MAIN receives real 403-byte `0xEF` scope frame -> stages in dedicated RAM_WF_TX_BUF
    #         AND prove CAT1_flush concurrency:
    #         (a) real stock `cat_stage_reply` (with PEND=1 pre-set!) preempts WF with zero deadlock;
    #         (b) anti-starvation [C1]: incoming CAT-1 cmd (port==2, e.g. WF0;) yields WF so TEND stays 1;
    #         (c) WF never collides mid-TX; (d) mid-WF 0xEF never tears RAM_WF_TX_BUF!
    rx.run(mmeta["labels"]["main_sci1_rx_hook"])
    assert rx.r[1] == 0 and rx.rh(RAM_SCI1_RX_LEN) == 0
    assert rx.rb(RAM_WF_STATE + 5) == 1, "wf_tx_pend should be 1"
    assert rx.rh(RAM_CAT1_TX_LEN) == 0, "Stock CAT-1 buffer 0x000328CE must NOT be touched by WF!"

    # Simulate REAL stock `cat_stage_reply` (0xFFF3DB90): writes 0x000328CE, sets LEN=12 AND PEND=1!
    rx.write_bytes(RAM_CAT1_TX_BUF, b"FA014074000;")
    rx.wh(RAM_CAT1_TX_LEN, 12)
    rx.wb(RAM_CAT1_TX_PEND, 1)
    # Flush tick 1: stock CAT reply MUST go out FIRST (even with PEND=1 pre-set!); WF stays pending!
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert sci0_wire_tx == [b"FA014074000;"], f"Stock CAT reply did not preempt WF: {sci0_wire_tx}"
    assert rx.rh(RAM_CAT1_TX_LEN) == 0 and rx.rb(RAM_CAT1_TX_PEND) == 1
    assert rx.rb(RAM_WF_STATE + 5) == 1, "WF should remain queued while CAT reply is shifting out!"
    # Flush tick 2 while CAT reply is still shifting out (SCI0 busy, TEND=0, SCR=0xA4): MUST NOT start WF!
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert len(sci0_wire_tx) == 1, "CRITICAL: WF started mid-CAT-reply!"
    # Simulate SCI0 TEI0 ISR finishing the CAT reply (calls 0xFFEA6C62 -> PEND=0, SCR=0, TEND=1)!
    sci0_finish_tei0()
    # [C1] Anti-starvation test: put a CAT-1 command (port==2, e.g. WF0;/FA;) at head of shared FIFO!
    # CAT1_flush MUST yield (leave TEND=1 and wf_tx_pend=1) so CAT_main_task runs WF0;/FA; on THIS tick!
    cat_rx_head_port[0] = 2
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert len(sci0_wire_tx) == 1 and rx.rb(REG_SCI0_SSR) == 0x04 and rx.rb(RAM_WF_STATE + 5) == 1, \
        "CRITICAL [C1]: WF starved waiting CAT-1 command in shared FIFO!"
    # CAT-1 command popped (FIFO now empty -> port==5): NOW WF flushes cleanly & sets PEND=1!
    cat_rx_head_port[0] = 5
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert len(sci0_wire_tx) == 2 and len(sci0_wire_tx[1]) == 416
    assert rx.rb(RAM_CAT1_TX_PEND) == 1 and rx.rb(RAM_WF_STATE + 5) == 0
    # Verify a subsequent CAT reply arriving mid-WF TX is ALSO deferred until WF finishes!
    rx.write_bytes(RAM_CAT1_TX_BUF, b"SM0042;")
    rx.wh(RAM_CAT1_TX_LEN, 7)
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert len(sci0_wire_tx) == 2, "CRITICAL: CAT reply hijacked SCI0 mid-WF frame!"
    # Verify a new 0xEF arriving mid-WF TX is cleanly dropped WITHOUT tearing RAM_WF_TX_BUF!
    orig_wf_buf = rx.read_bytes(RAM_WF_TX_BUF, 416)
    disp_to_main_wire.append(ef_wire)
    rx.run(mmeta["labels"]["main_sci1_rx_hook"])
    assert rx.r[1] == 0 and rx.rb(RAM_WF_STATE + 5) == 0
    assert rx.read_bytes(RAM_WF_TX_BUF, 416) == orig_wf_buf, "CRITICAL: RAM_WF_TX_BUF torn mid-TX!"
    # Simulate TEI0 ISR finishing the WF frame -> queued SM0042; CAT reply now flushes cleanly!
    sci0_finish_tei0()
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    assert sci0_wire_tx[2] == b"SM0042;", f"Queued CAT reply failed to flush after WF: {sci0_wire_tx}"

    parsed = decode_wf_cat_frame(sci0_wire_tx[1])
    expected_bins = [(255 - min(demo_800[2 * i], demo_800[2 * i + 1])) >> 2 for i in range(400)]
    assert parsed["seq"] == 0
    assert parsed["freq_hz"] == 14_074_000
    assert parsed["span_idx"] == 6
    assert parsed["mode_char"] == "2"  # CAT USB (translated via stock 0xFFE80378!)
    assert parsed["bins"] == expected_bins
    print(f"  [PASS] Step 7: CAT1_flush arbitration verified (strict CAT priority, [C1] CAT-1 anti-starvation yield, "
          f"zero mid-TX hijack/tear, WF decoded bit-for-bit: freq={parsed['freq_hz']} Hz, "
          f"span={parsed['span_idx']}, mode='{parsed['mode_char']}', bins={min(parsed['bins'])}..{max(parsed['bins'])}/63).")

    # STEP 8: Verify OOB band_idx (0xFF) + huge freq (> 999,999,999 Hz) clamp safely without emitting ';'
    sci0_finish_tei0()
    rx.wh(RAM_CAT1_TX_LEN, 0)
    rx.wb(RAM_SCOPE_SPAN_CTR + 0, 3)
    rx.hooks[ADDR_GET_RX_FREQ] = lambda e: (e.r.__setitem__(1, 1_234_567_890), setattr(e, "pc", e.pop32()))
    rx.hooks[ADDR_GET_BAND_IDX] = lambda e: (e.r.__setitem__(1, 0xFF), setattr(e, "pc", e.pop32()))
    arm.ww(DISP_UART_MGR + 0x1C, 0)  # simulate 3ms pacing timer elapsed
    arm.ww(DISP_RSPI2_STATS + 0x18, 3)
    arm.run_call(DISP_CAVE_START)
    arm.ww(DISP_RSPI2_STATS + 0x18, 4)
    arm.run_call(DISP_CAVE_START)
    drain_disp_mbx()
    rx.run(mmeta["labels"]["main_sci1_rx_hook"])
    rx.run(ADDR_CAT1_FLUSH_HOOK)
    p2 = decode_wf_cat_frame(sci0_wire_tx[-1])
    assert p2["freq_hz"] == 0 and p2["span_idx"] == 3 and p2["seq"] == 1
    print("  [PASS] Step 8: OOB band_idx (0xFF) & >999MHz freq clamped safely (0 internal ';').")

    # STEP 9 (F1/F3): the MAIN RX hook drops 0xEF frames with a bad check byte, with any body byte
    #         outside 0x80..0xBF, or while CAT-1 is below 37,500 baud (baud lowered after `WF2;`).
    def rx_hook_stages(wire: bytes) -> bool:
        sci0_finish_tei0()
        rx.wh(RAM_CAT1_TX_LEN, 0)
        rx.wb(RAM_WF_STATE + 5, 0)
        disp_to_main_wire.append(wire)
        rx.run(mmeta["labels"]["main_sci1_rx_hook"])
        assert rx.r[1] == 0 and rx.rh(RAM_SCI1_RX_LEN) == 0, "0xEF frame must be consumed"
        return rx.rb(RAM_WF_STATE + 5) == 1

    bad_ck = bytearray(ef_wire)
    bad_ck[-1] = WIRE_SAFE_BASE | ((bad_ck[-1] + 1) & 0x3F)
    bad_body = bytearray(ef_wire)
    bad_body[100] = 0x7F
    bad_body[-1] = WIRE_SAFE_BASE | ((sum(bad_body[:-1])) & 0x3F)   # check matches, byte out of range
    assert rx_hook_stages(ef_wire)
    assert not rx_hook_stages(bytes(bad_ck)) and not rx_hook_stages(bytes(bad_body))
    set_sci0_baud(rx, SCI0_REGS_4800)
    assert rx.rb(RAM_WF_STATE) == 2 and not rx_hook_stages(ef_wire)
    set_sci0_baud(rx, SCI0_REGS_38400)
    assert rx_hook_stages(ef_wire)
    print("  [PASS] Step 9: RX hook drops bad-check / out-of-range-byte frames, and drops frames while "
          "CAT-1 runs at 4800 (rate 2 still set); stages them again at 38400.")

    if args.emit_dir:
        out_dir = args.emit_dir
        os.makedirs(out_dir, exist_ok=True)
        patched_disp_sfl = encode_sfl(disp_hdr, bytes(patched_disp), key)
        with open(os.path.join(out_dir, "FTX-1_DISPLAY_V0110.SFL"), "wb") as f:
            f.write(patched_disp_sfl)
        with open(os.path.join(out_dir, "FTX-1_MAIN_V0113.SFL"), "wb") as f:
            f.write(patched_main_sfl)
        print(f"\n  Emitted patched SFL pair to {out_dir}/")

    print("\nALL 10 HARDENED DUAL-CPU (ARMv7-A DISPLAY <-> RX65N MAIN) VERIFICATION STEPS PASSED.")


def assert_eq(a, b, msg):
    assert a == b, f"{msg}: got {a!r}, expected {b!r}"


if __name__ == "__main__":
    main()
