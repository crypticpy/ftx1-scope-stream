#!/usr/bin/env python3
"""FTX-1 DISPLAY V01.10 Path-A Scope Stream: Non-Blocking ARMv7-A Patch Assembler & Verifier.

Hardened against every adversarial audit finding (Cycles 1-4):
  - Dedicated unused scope opcode `0xEF` (403 bytes fixed: `[0xEF, seq, bin[0..399], check]`):
      ZERO collision with stock `0xF2` option-fwupdate namespace! Stock `uart_send_pkt`
      (`0x6041464C` / `0x60414694`) is 100% UNMODIFIED!
      Self-resyncing wire encoding: every byte after the `0xEF` is `0x80 | v` (v 6-bit), so it
      lies in `0x80..0xBF`, which holds no stock MAIN SCI1 first-byte opcode and is not `0xEF`:
      seq = `0x80 | (seq & 0x3F)`, bin = `0x80 + (min(a,b) >> 2)`,
      check = `0x80 | ((0xEF + seq + sum(bins)) & 0x3F)`.
  - 100% NON-BLOCKING `spi_slave_task` (prio 5) TX path:
      NEVER calls blocking `uart_send_pkt` (`0x6041464C`), `alloc_tx_slot` (`0x604C1934` ->
      `tloc_mtx(-1)`), or `enqueue_tx` (`0x604C1A1C` -> `dly_tsk(1)` + `twai_sem(-1)`).
      Order: `twai_sem(sem, TMO_POL=0)` on `[0x607C02B8+0x20]`; check pacing
      `[0x607C02B8+0x1C]==0` and SCIF5 ring `[0x608C0AC4+0x20]==0` (no unlocked pre-check);
      reserve `[0x607C02B8+0x1C]=3`; `sig_sem` (`0x6047A4C8`) -- the semaphore is held only for
      check-and-reserve, never across the build or the send (it has no priority inheritance and
      the pri-3 pacer task waits on it). Then `tloc_mtx(mtx, TMO_POL=0)` on `[pool+0x84]`,
      slot via `0x604CF570`, `unl_mtx`; build the 403-byte `0xEF` packet in the slot under a
      seqlock on the RSPI2 frame counter (torn frame -> discard and retry next pass); commit
      state; `snd_mbx` (`0x6047A5E8`).
      The reservation is NOT atomic with respect to stock `enqueue_tx` (`0x604C1A1C`), which
      polls `+0x1C` without the semaphore and sets it only after sending; reserving before the
      build narrows that race but leaves the stock-level race between producers in place.
  - Dedicated non-DMA unreferenced internal SRAM (`0x606C8000`) guarded by 32-bit magic
    `0x57463031` ("WF01") so cold-boot SRAM garbage never enables streaming.
  - Checks `[0x607C07D1] == 0` (SD fwupdate UART pause) and `[0x607C02B8+0x30] != 0`.
  - Clears `*out_entry` (`[r4] = 0`), clamps `rate_div <= 9`, and resets `div_cnt = 0` in `hook_rx_f3`.
  - Bumps `spi_slave_task` `t_ctsk.stksz` (`0x604D1048`) from `0x100` to `0x800` (from 896 KB heap).
  - Pure 6-bit printable ASCII CAT-1 `WF...;` wire format (`0x3E..0x7D`, `'>'..'}'`):
    416 bytes exact, zero ';', 100% lossless ASCII & UTF-8.
"""

import os
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sfl_tool import check_only_declared_changes, decode_sfl, encode_sfl, recover_key_from_main_sfl

DBASE = 0x60400000

# Verified DISPLAY V01.10 addresses (from disassembly)
ADDR_COPY_850_TO_SPI = 0x604101A4  # original BL target at 0x60410424
ADDR_SPI_HOOK_SITE = 0x60410424    # bl 0x604101a4 inside spi_slave_task
ADDR_CAVE_START = 0x604104F8       # dead testmode() routine (568 bytes free: 0x604104f8..0x60410730)
ADDR_UART_RX_PARSE = 0x604C9858    # uart_rx_parse(this, rx_buf, rx_len, out_entry)
ADDR_UART_RX_HOOK = 0x604C987C     # b 0x604c98a8 (after 0x1B / 0x06 special-opcode checks)
ADDR_UART_RX_CONT = 0x604C98A8     # normal 53-entry opcode table scan
ADDR_SPI_TASK_STKSZ = 0x604D1048   # spi_slave_task t_ctsk.stksz (stock 0x100 -> 0x800)

# Verified DISPLAY V01.10 uITRON kernel & pool primitives (ALL non-blocking when timeout=0!)
ADDR_TWAI_SEM = 0x6047BE8C         # twai_sem(r0=semid, r1=tmout); tmout=0 (TMO_POL) -> 0 or -50!
ADDR_SIG_SEM = 0x6047A4C8          # sig_sem(r0=semid)
ADDR_TLOC_MTX = 0x6047B160         # tloc_mtx(r0=mtxid, r1=tmout); tmout=0 (TMO_POL) -> 0 or -50!
ADDR_UNL_MTX = 0x6047C0D0          # unl_mtx(r0=mtxid)
ADDR_POOL_NEXT = 0x604CF570        # pool_next_idx(r0=pool) -> r0 = 0..31
ADDR_SND_MBX = 0x6047A5E8          # snd_mbx(r0=mbxid, r1=pkt) — non-blocking!

# Verified DISPLAY V01.10 RAM addresses
RAM_UART_MGR = 0x607C02B8          # +0x1C=3ms pacing cnt, +0x20=sem_id, +0x30=uart_base
RAM_RSPI2_STATS = 0x607C4010       # +0x18 = RSPI2 RF-scope DMA frame counter (0x60444fdc)
RAM_UART_PAUSE_FLAG = 0x607C07D1   # nonzero during SD fwupdate / UART pause (0x604146a0)
RAM_SCIF5_TX_CTX = 0x608C0AC4      # +0x20 (uint16) = SCIF5 software TX ring byte count (0x6041cdf0)
RAM_SCOPE_VISIBLE = 0x60970AB8     # 800 visible RF scope bins (0x60970A9F + 25), inverted (255=floor)

# Unreferenced, non-DMA internal SRAM (image ends 0x606C2FBC; stack starts 0x606DC000; 0 refs in 0x606C3000..0x606CFFFF)
RAM_STATE_BASE = 0x606C8000
STATE_MAGIC = 0x57463031           # "WF01"
# Layout inside RAM_STATE_BASE (0x606C8000):
#   +0x00: uint8  rate_div   (0 = OFF, 1..9 = emit every Nth new RSPI2 sweep)
#   +0x01: uint8  div_cnt    (running counter)
#   +0x02: uint8  seq        (frame sequence; only the low 6 bits go on the wire)
#   +0x03: uint8  reserved
#   +0x04: uint32 last_fc    (last RSPI2 frame counter emitted)
#   +0x08: uint32 magic      (must equal STATE_MAGIC or state is treated as uninitialized/OFF)
# (Packet is built directly into the allocated 1,032 B TX pool slot: 0 extra RAM, 0 memcpy!)

SCOPE_UART_OPCODE = 0xEF           # Dedicated unused opcode (403 bytes fixed: [0xEF, seq, 400 bins, check])
SCOPE_WIRE_LEN = 403
# Every byte after the leading 0xEF is `WIRE_SAFE_BASE | v` with v a 6-bit value, i.e. in 0x80..0xBF.
# Stock MAIN SCI1 first-byte opcodes (switch 0xFFEA267B..0xFFEA26F2): 0x06 0x15 0x4F 0x5A 0x65
# 0xC3 0xC4 0xC5 0xE0..0xE8 0xF0 0xF1 0xF2 0xFD 0xFE; none of them, and not 0xEF, is in 0x80..0xBF.
WIRE_SAFE_BASE = 0x80
WIRE_SAFE_MASK = 0xC0              # (b & WIRE_SAFE_MASK) == WIRE_SAFE_BASE  <=>  0x80 <= b <= 0xBF

ADDR_CAVE_END = 0x60410730         # exclusive; stock code resumes here (literal pool from 0x60410734)
ADDR_UART_SEND_PKT = 0x60414694    # stock uart_send_pkt body; must stay untouched

ADDR_DEMO_TRACE_800 = 0x60675404   # Yaesu's built-in 800-bin demo waveform in DISPLAY ROM


def assemble_arm(asm_src: str) -> bytes:
    """Assemble ARMv7-A code via Apple LLVM clang and extract raw .text bytes."""
    with tempfile.TemporaryDirectory() as td:
        obj_path = os.path.join(td, "patch.o")
        p = subprocess.run(
            ["/usr/bin/clang", "-target", "armv7a-none-eabi", "-c", "-x", "assembler", "-", "-o", obj_path],
            input=asm_src.encode("ascii"),
            capture_output=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"clang assemble failed:\n{p.stderr.decode()}")
        with open(obj_path, "rb") as f:
            elf = f.read()
        e_shoff = struct.unpack_from("<I", elf, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
        shstr_off = struct.unpack_from("<I", elf, e_shoff + e_shstrndx * e_shentsize + 16)[0]
        for idx in range(e_shnum):
            sh = e_shoff + idx * e_shentsize
            sh_name, _, _, _, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf, sh)
            end = elf.find(b"\x00", shstr_off + sh_name)
            name = elf[shstr_off + sh_name : end].decode("ascii")
            if name == ".text":
                return elf[sh_offset : sh_offset + sh_size]
        raise RuntimeError(".text section not found in assembled ELF")


def encode_branch(pc: int, target: int, link: bool = False, cond: int = 0xE) -> bytes:
    diff = target - (pc + 8)
    if diff % 4 != 0:
        raise ValueError(f"Unaligned branch {pc:#x} -> {target:#x}")
    imm24 = (diff >> 2) & 0xFFFFFF
    word = (cond << 28) | (0xB << 24 if link else 0xA << 24) | imm24
    return struct.pack("<I", word)


def build_display_patch(disp_bytes: bytes) -> tuple[bytearray, dict]:
    """Assemble and apply hardened non-blocking Path-A hooks onto stock DISPLAY V01.10."""
    patched = bytearray(disp_bytes)

    # Sanity-check exact stock bytes at all patch sites AND every called uITRON kernel routine
    # (explicit raises, not assert, so `python3 -O` keeps the guard).
    for addr, want in [
        (ADDR_SPI_HOOK_SITE, 0xEBFFFF5E),
        (ADDR_UART_RX_HOOK, 0xEA000009),
        (ADDR_SPI_TASK_STKSZ, 0x100),
        (ADDR_TWAI_SEM, 0xE92D47F0),
        (ADDR_SIG_SEM, 0xE92D4070),
        (ADDR_TLOC_MTX, 0xE92D5FF0),
        (ADDR_UNL_MTX, 0xE92D47F0),
        (ADDR_POOL_NEXT, 0xE92D4070),
        (ADDR_SND_MBX, 0xE92D4070),
    ]:
        got = struct.unpack_from("<I", patched, addr - DBASE)[0]
        if got != want:
            raise ValueError(f"DISPLAY stock word at {addr:#010x} is {got:#010x}, expected {want:#010x}")

    # 0. spi_slave_task stack size 0x100 -> 0x800 (2048 B from 896 KB RTOS heap): see `writes` below.
    # 1. Cave code at 0x604104F8 (dead testmode(), 0x604104F8..0x60410730 = 568 bytes available).
    #    Stock uart_send_pkt (0x6041464C / 0x60414694) is 100% UNMODIFIED!
    cave_asm = f"""
        .arm
    hook_scope_tx:
        push {{r4, r5, r6, r7, r8, r9, r10, lr}}   @ 8 regs = 32 B (8-byte AAPCS SP aligned!)
        @ Call original copy_850_to_spi(0x604101a4) first so stock RSPI0 is untouched
        .word 0xE7F000F0             @ patched -> bl 0x604101a4

        @ Verify cold-boot magic word at RAM_STATE_BASE + 8 before trusting RAM!
        ldr  r4, =0x{RAM_STATE_BASE:08X}
        ldr  r0, [r4, #8]
        ldr  r1, =0x{STATE_MAGIC:08X}
        cmp  r0, r1
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ uninitialized cold boot -> OFF

        ldrb r0, [r4, #0]            @ r0 = rate_div
        cmp  r0, #0
        popeq {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ OFF -> return immediately

        @ Safety guard 1: never inject scope frames during SD fwupdate / UART pause ([0x607C07D1] != 0)
        ldr  r1, =0x{RAM_UART_PAUSE_FLAG:08X}
        ldrb r1, [r1]
        cmp  r1, #0
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}

        @ Check live RSPI2 RF-scope frame counter fc at [0x607c4010 + 0x18]
        ldr  r1, =0x{RAM_RSPI2_STATS:08X}
        ldr  r2, [r1, #0x18]
        ldr  r3, [r4, #4]            @ last_fc
        cmp  r2, r3
        popeq {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ no new sweep yet -> skip duplicate

        @ Apply sweep rate divider. A sweep skipped by the divider is consumed here
        @ (div_cnt and last_fc committed). A sweep that is DUE commits last_fc/div_cnt/seq
        @ only after its frame is built consistently (see the seqlock below); every drop
        @ path before that leaves them untouched, so the next pass retries the newest sweep.
        ldrb r1, [r4, #1]            @ div_cnt
        add  r1, r1, #1
        cmp  r1, r0
        strblo r1, [r4, #1]
        strlo  r2, [r4, #4]          @ last_fc = fc (divider-skipped sweep)
        poplo {{r4, r5, r6, r7, r8, r9, r10, pc}}

        @ Guard uart_base != 0 (early-boot safety)
        ldr  r5, =0x{RAM_UART_MGR:08X}
        ldr  r6, [r5, #0x30]         @ r6 = uart_base
        cmp  r6, #0
        popeq {{r4, r5, r6, r7, r8, r9, r10, pc}}

        @ Pacing semaphore [0x607C02B8+0x20] is held ONLY for check-and-reserve (F3): it is a plain
        @ counting semaphore (no priority inheritance) that the pri-3 pacer task (0x60414618) and
        @ stock enqueue_tx (0x604C1A68) wait on with TMO_FEVR, so it must never be held across the
        @ 400-iteration build or snd_mbx. twai_sem(sem_id, TMO_POL=0) never blocks.
        ldr  r9, [r5, #0x20]         @ r9 = pacing sem_id
        mov  r0, r9
        mov  r1, #0                  @ TMO_POL = 0 -> immediate return (-50 if held)
        .word 0xE7F000F1             @ patched -> bl 0x6047BE8C (twai_sem)
        cmp  r0, #0
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ busy -> drop without blocking (nothing held)
        @ The only check of pacing countdown [0x607C02B8+0x1C] and SCIF5 ring count
        @ [0x608C0AC4+0x20]; it runs under the semaphore (no unlocked pre-check).
        ldr  r1, =0x{RAM_SCIF5_TX_CTX:08X}
        ldr  r8, [r5, #0x1C]
        ldrh r0, [r1, #0x20]
        orrs r8, r8, r0              @ r8 == 0 iff pacing idle AND SCIF5 ring empty
        moveq r0, #3
        streq r0, [r5, #0x1C]        @ reserve the 3-tick pacing window BEFORE building (F1/F3)
        mov  r0, r9
        .word 0xE7F000F2             @ patched -> bl 0x6047A4C8 (sig_sem) -- released on every path
        cmp  r8, #0
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ busy -> sem already released, nothing reserved
        @ F1 (residual, NOT closed): the reservation is not atomic with respect to stock
        @ enqueue_tx (0x604C1A1C). Stock polls +0x1C WITHOUT the semaphore (0x604C1A2C), sends
        @ (0x604C1A5C), and only then takes the semaphore and writes +0x1C=3 (0x604C1A68..70).
        @ A stock producer that passed its unlocked poll before our reservation can therefore
        @ still send in the same pacing window as us. Reserving before the build narrows that
        @ window to the stock producer's own poll-to-send gap; the same race already exists
        @ between two stock producers and cannot be closed without patching stock enqueue_tx.
        @ From here on every exit leaves the reservation standing. It is never undone: the pacer
        @ task decrements +0x1C toward 0 once per wake-up (0x6041461C..0x60414624, under the
        @ semaphore; loop skips when +0x1C <= 0), so a reservation that sends nothing only costs
        @ one 3-tick pacing period for every producer.

        @ Compute uart_ctx = uart_base + 0x8210, pool = uart_ctx + 0x8118
        movw r0, #0x8210
        add  r6, r6, r0              @ r6 = uart_ctx
        movw r0, #0x8118
        add  r7, r6, r0              @ r7 = pool

        @ Non-blocking pool mutex acquire: tloc_mtx(mtx_id, TMO_POL=0). Held only for
        @ pool_next_idx (a pure 32-slot round-robin index, 0x604CF570/0x604CF874: no in-use
        @ flags), so an allocated slot that is later discarded needs no freeing.
        ldr  r9, [r7, #0x84]         @ r9 = pool mtx_id
        mov  r0, r9
        mov  r1, #0                  @ TMO_POL = 0 -> immediate return (-50 if held)
        .word 0xE7F000F3             @ patched -> bl 0x6047B160 (tloc_mtx)
        cmp  r0, #0
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ busy -> drop (nothing held; reservation stands)
        mov  r0, r7
        .word 0xE7F000F4             @ patched -> bl 0x604CF570 (pool_next_idx -> r0 = 0..31)
        add  r0, r7, r0, lsl #2
        ldr  r8, [r0, #4]            @ r8 = slot ptr
        mov  r0, r9
        .word 0xE7F000F5             @ patched -> bl 0x6047C0D0 (unl_mtx)
        cmp  r8, #0
        popeq {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ no slot -> drop (nothing held)

        @ Build the 403-byte `0xEF` packet DIRECTLY in the slot (0 memcpy):
        @   [+4]=0x00AA (uITRON tag), [+6]=403 (wire len), [+8]=0xEF, [+9]=0x80|seq6,
        @   [+10..+409]=0x80|(peak>>2) for 400 bins, [+410]=0x80|(sum(wire[0..401]) & 0x3F).
        @ Every byte after the leading 0xEF is in 0x80..0xBF, a range that holds no stock MAIN
        @ SCI1 first-byte opcode and not 0xEF, so after a lost byte MAIN's parser discards the
        @ remainder one byte at a time and resyncs on the next 0xEF (see ftx1_main_proto.py).
        @ The slot is the snapshot: once the seqlock check passes, later ISR writes to the
        @ source cannot change what is sent.
        mov  r0, #0xAA
        strh r0, [r8, #4]
        movw r0, #{SCOPE_WIRE_LEN}
        strh r0, [r8, #6]
        mov  r0, #0x{SCOPE_UART_OPCODE:02X}
        strb r0, [r8, #8]            @ wire[0] = 0xEF
        ldrb r5, [r4, #2]            @ seq counter (advanced only on commit below); r5 is free now
        and  r5, r5, #0x3F
        orr  r5, r5, #0x{WIRE_SAFE_BASE:02X}     @ r5 = wire seq 0x80..0xBF
        strb r5, [r8, #9]            @ wire[1] = seq
        add  r0, r0, r5              @ r0 = running sum (0xEF + seq)

        @ F2 seqlock. The only writer of fc and the source bins in the ISR path is the RSPI2
        @ callback 0x60444FC0, run from the intno 0x2E handler 0x60463DC4 (DINH table entry at
        @ 0x606B4B20, callback slot [0x607C5028] set at 0x604453D8). It increments fc
        @ (0x60444FD8..E0) BEFORE it copies the new sweep (0x6044500C bl 0x60461394, a direct
        @ BL with no other caller, tail-branching to 0x604C0B2C, which does a synchronous CPU
        @ memcpy 0x604BDC20 / memset 0x604BDCFC of 0x352 B over 0x60970A9F, plus the demo-trace
        @ copy 0x604BDDB0 over 0x60970AB8). Nothing is deferred to a task. On this single-core
        @ PE the handler runs to completion before task code resumes, and interrupts are taken
        @ precisely between instructions, so no barrier is needed. Hence if fc_start (read
        @ here, after every kernel call) equals fc_end (read after the last source load), no
        @ copy ran or was in progress at any point during the loop and all 400 bins come from
        @ one sweep. If they differ, discard: no send and no commit of last_fc/div_cnt/seq, so
        @ the next pass sees fc != last_fc and retries with the newer sweep.
        @ Not covered: writers outside that callback that do NOT bump fc -- the 0xFF clear at
        @ 0x604C0A90 (via 0x604613B8 from 0x604C5B58) and the init at 0x604C1634. A clear
        @ mid-build can still blend floor bins with live ones (checksum stays valid); their
        @ execution context and frequency are unverified.
        ldr  r9, =0x{RAM_RSPI2_STATS:08X}
        ldr  r10, [r9, #0x18]        @ r10 = fc_start

        @ Peak-hold 2:1 downsample of 800 visible pixels (0x60970AB8 -> slot + 10)
        @ Polarity is inverted (255=floor, smaller=stronger signal), so peak-hold = min(a, b).
        @ Each output byte is 0x80 + (min(a, b) >> 2): a 6-bit level in the safe range.
        ldr  r1, =0x{RAM_SCOPE_VISIBLE:08X}
        add  r2, r8, #10             @ out_ptr = slot + 10
        mov  r3, #400
        mov  r7, #0x{WIRE_SAFE_BASE:02X}  @ r7 (pool) is no longer needed
    ds_loop:
        ldrb lr, [r1], #1            @ lr is saved by the push; free as scratch until the pop
        ldrb r12, [r1], #1
        cmp  r12, lr
        movlo lr, r12                @ lr = min(a, b)
        add  lr, r7, lr, lsr #2      @ lr = 0x80 + (min >> 2), 0x80..0xBF
        strb lr, [r2], #1
        add  r0, r0, lr              @ sum += wire byte
        subs r3, r3, #1
        bne  ds_loop
        and  r0, r0, #0x3F
        orr  r0, r0, #0x{WIRE_SAFE_BASE:02X}
        strb r0, [r2]                @ slot[410] = 0x80 | (sum & 0x3F)

        ldr  r0, [r9, #0x18]         @ fc_end
        cmp  r0, r10
        popne {{r4, r5, r6, r7, r8, r9, r10, pc}}  @ torn -> discard (nothing held, nothing committed)

        @ Commit: last_fc = fc_start, div_cnt = 0, seq counter = wire seq + 1 (its low 6 bits
        @ are the next wire seq; 0xBF + 1 = 0xC0 wraps to 0x80 on the next send)
        str  r10, [r4, #4]
        mov  r0, #0
        strb r0, [r4, #1]
        add  r5, r5, #1
        strb r5, [r4, #2]

        @ Non-blocking mailbox enqueue OUTSIDE the semaphore: snd_mbx(mbx_id=[uart_ctx+0x81A0], slot)
        movw r0, #0x81A0
        add  r0, r6, r0
        ldr  r0, [r0]                @ r0 = mbx_id
        mov  r1, r8                  @ r1 = slot
        .word 0xE7F000F6             @ patched -> bl 0x6047A5E8 (snd_mbx, non-blocking!)
        pop  {{r4, r5, r6, r7, r8, r9, r10, pc}}

    hook_rx_f3:
        @ Entered from 0x604c987c inside uart_rx_parse(r12=this, r1=rx_buf, r2=opcode, r5=rx_len, r4=out_entry)
        @ Stack already has {{r4, r5, r6, lr}} pushed by 0x604c9858.
        cmp  r2, #0xF3
        .word 0xE7F000F7             @ patched -> bne 0x604c98a8
        @ Always clear *out_entry ([r4]) so residual-bytes loop never sees a stale table pointer
        mov  r0, #0
        str  r0, [r4]
        cmp  r5, #3
        poplo {{r4, r5, r6, pc}}     @ r0 is already 0 -> wait for remaining bytes
        ldrb r3, [r1, #1]            @ rate_div
        add  r0, r2, r3              @ 0xF3 + rate_div
        and  r0, r0, #0xFF
        ldrb r6, [r1, #2]            @ expected sum8
        cmp  r0, r6
        bne  rx_f3_done
        cmp  r3, #9                  @ reject out-of-range rate_div (> 9)
        bhi  rx_f3_done
        ldr  r6, =0x{RAM_STATE_BASE:08X}
        ldr  r0, [r6, #8]
        ldr  r2, =0x{STATE_MAGIC:08X}
        cmp  r0, r2
        beq  rx_f3_store
        @ First-time init of RAM_STATE_BASE (magic mismatch)
        mov  r0, #0
        str  r0, [r6, #0]
        str  r0, [r6, #4]
        str  r2, [r6, #8]            @ write STATE_MAGIC
    rx_f3_store:
        strb r3, [r6, #0]            @ store rate_div (0..9)
        mov  r0, #0
        strb r0, [r6, #1]            @ reset div_cnt cleanly on rate change
    rx_f3_done:
        mov  r0, #3                  @ consumed 3 bytes
        pop  {{r4, r5, r6, pc}}

    .ltorg
    """
    cave_code = bytearray(assemble_arm(cave_asm))
    if ADDR_CAVE_START + len(cave_code) > ADDR_CAVE_END:
        raise ValueError(f"Cave overflow: {len(cave_code)} > {ADDR_CAVE_END - ADDR_CAVE_START}")

    markers = {
        0xE7F000F0: (ADDR_COPY_850_TO_SPI, True, 0xE),   # BL 0x604101a4
        0xE7F000F1: (ADDR_TWAI_SEM, True, 0xE),          # BL 0x6047BE8C
        0xE7F000F2: (ADDR_SIG_SEM, True, 0xE),           # BL 0x6047A4C8
        0xE7F000F3: (ADDR_TLOC_MTX, True, 0xE),          # BL 0x6047B160
        0xE7F000F4: (ADDR_POOL_NEXT, True, 0xE),         # BL 0x604CF570
        0xE7F000F5: (ADDR_UNL_MTX, True, 0xE),           # BL 0x6047C0D0
        0xE7F000F6: (ADDR_SND_MBX, True, 0xE),           # BL 0x6047A5E8
        0xE7F000F7: (ADDR_UART_RX_CONT, False, 0x1),     # BNE 0x604c98a8
    }
    patched_markers = set()
    hook_rx_f3_addr = None
    for off in range(0, len(cave_code), 4):
        w = struct.unpack_from("<I", cave_code, off)[0]
        if w == 0xE35200F3:
            hook_rx_f3_addr = ADDR_CAVE_START + off
        if w in markers:
            real_tgt, is_link, cond = markers[w]
            cave_code[off : off + 4] = encode_branch(ADDR_CAVE_START + off, real_tgt, link=is_link, cond=cond)
            patched_markers.add(w)
    if patched_markers != set(markers.keys()):
        raise ValueError(f"Missing markers: {set(markers.keys()) - patched_markers}")
    if hook_rx_f3_addr is None:
        raise ValueError("cave has no 'cmp r2,#0xF3' entry for the UART RX hook")

    # Every byte this patch changes is written through `writes`; the declared regions handed to
    # sfl_tool.check_only_declared_changes are derived from this one list.
    writes = [
        (ADDR_SPI_TASK_STKSZ, struct.pack("<I", 0x800)),
        (ADDR_CAVE_START, bytes(cave_code)),
        (ADDR_SPI_HOOK_SITE, encode_branch(ADDR_SPI_HOOK_SITE, ADDR_CAVE_START, link=True)),
        (ADDR_UART_RX_HOOK, encode_branch(ADDR_UART_RX_HOOK, hook_rx_f3_addr, link=False)),
    ]
    regions = apply_writes(patched, DBASE, writes)

    return patched, {
        "cave_addr": ADDR_CAVE_START,
        "cave_len": len(cave_code),
        "hook_rx_f3_addr": hook_rx_f3_addr,
        "regions": regions,
    }


def apply_writes(image: bytearray, base: int, writes: list[tuple[int, bytes]]) -> list[tuple[int, int]]:
    """Apply (addr, data) writes to `image` and return their half-open absolute regions, sorted.

    Raises ValueError on overlapping writes or a write outside the image.
    """
    regions = sorted((addr, addr + len(data)) for addr, data in writes)
    for (_, end), (start, _) in zip(regions, regions[1:]):
        if start < end:
            raise ValueError(f"overlapping patch writes at {start:#x}")
    for addr, data in writes:
        off = addr - base
        if off < 0 or off + len(data) > len(image):
            raise ValueError(f"patch write {addr:#x}+{len(data)} outside image")
        image[off : off + len(data)] = data
    return regions


class MiniARMv7Emu:
    """Strict ARMv7-A instruction interpreter (poisoned default RAM optional for cold-boot tests)."""

    def __init__(self, rom: bytes, rom_base: int = DBASE, default_ram_byte: int = 0x00):
        self.rom = rom
        self.rom_base = rom_base
        self.default_ram_byte = default_ram_byte
        self.ram: dict[int, int] = {}
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = 0
        self.hooks: dict[int, callable] = {}
        self.min_sp = 0xFFFFFFFF

    def write_bytes(self, addr: int, data: bytes):
        for i, b in enumerate(data):
            self.ram[addr + i] = b

    def read_bytes(self, addr: int, length: int) -> bytes:
        return bytes(self.rb(addr + i) for i in range(length))

    def rb(self, addr: int) -> int:
        if addr in self.ram:
            return self.ram[addr]
        if self.rom_base <= addr < self.rom_base + len(self.rom):
            return self.rom[addr - self.rom_base]
        return self.default_ram_byte

    def wb(self, addr: int, val: int):
        self.ram[addr] = val & 0xFF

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

    def cond_ok(self, cond: int) -> bool:
        return {
            0x0: self.Z == 1,
            0x1: self.Z == 0,
            0x2: self.C == 1,
            0x3: self.C == 0,
            0x8: self.C == 1 and self.Z == 0,
            0x9: self.C == 0 or self.Z == 1,
            0xA: self.N == self.V,
            0xB: self.N != self.V,
            0xC: self.Z == 0 and self.N == self.V,
            0xD: self.Z == 1 or self.N != self.V,
            0xE: True,
        }[cond]

    def set_nz(self, val: int):
        val &= 0xFFFFFFFF
        self.N = (val >> 31) & 1
        self.Z = 1 if val == 0 else 0

    def sub_flags(self, a: int, b: int) -> int:
        a &= 0xFFFFFFFF
        b &= 0xFFFFFFFF
        res = (a - b) & 0xFFFFFFFF
        self.set_nz(res)
        self.C = 1 if a >= b else 0
        self.V = 1 if (((a ^ b) & (a ^ res)) >> 31) else 0
        return res

    def add_flags(self, a: int, b: int) -> int:
        a &= 0xFFFFFFFF
        b &= 0xFFFFFFFF
        full = a + b
        res = full & 0xFFFFFFFF
        self.set_nz(res)
        self.C = 1 if full > 0xFFFFFFFF else 0
        self.V = 1 if ((~(a ^ b) & (a ^ res)) >> 31) & 1 else 0
        return res

    def run_call(self, entry: int, sp: int = 0x606DC000, max_steps: int = 50000):
        SENTINEL = 0xDEAD0000
        self.r[13] = sp
        self.r[14] = SENTINEL
        self.r[15] = entry
        self.min_sp = sp
        steps = 0
        while self.r[15] != SENTINEL:
            steps += 1
            if steps > max_steps:
                raise RuntimeError(f"Exceeded {max_steps} steps at PC={self.r[15]:#x}")
            pc = self.r[15]
            if self.r[13] < self.min_sp:
                self.min_sp = self.r[13]
            if pc in self.hooks:
                self.hooks[pc](self)
                continue
            w = self.rw(pc)
            self.r[15] = (pc + 4) & 0xFFFFFFFF
            cond = (w >> 28) & 0xF
            if not self.cond_ok(cond):
                continue

            if (w & 0x0E000000) == 0x0A000000:
                link = (w >> 24) & 1
                imm24 = w & 0xFFFFFF
                if imm24 & 0x800000:
                    imm24 -= 0x1000000
                if link:
                    self.r[14] = (pc + 4) & 0xFFFFFFFF
                self.r[15] = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
                continue

            if (w & 0x0FFFFFF0) == 0x012FFF10:
                self.r[15] = self.r[w & 0xF] & ~1
                continue

            if (w & 0x0FF00000) == 0x03000000:
                rd = (w >> 12) & 0xF
                imm16 = ((w >> 4) & 0xF000) | (w & 0xFFF)
                self.r[rd] = imm16
                continue

            if (w & 0x0E000000) == 0x08000000:
                P = (w >> 24) & 1
                U = (w >> 23) & 1
                W = (w >> 21) & 1
                L = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                regs = [i for i in range(16) if (w >> i) & 1]
                base = self.r[rn]
                if U == 0:
                    addr = base - 4 * len(regs)
                    new_base = addr
                    if P == 0:
                        addr += 4
                else:
                    addr = base + (4 if P else 0)
                    new_base = base + 4 * len(regs)
                for reg in regs:
                    if L:
                        self.r[reg] = self.rw(addr)
                    else:
                        self.ww(addr, self.r[reg])
                    addr += 4
                if W:
                    self.r[rn] = new_base & 0xFFFFFFFF
                continue

            if (w & 0x0E4000F0) == 0x004000B0:
                P = (w >> 24) & 1
                U = (w >> 23) & 1
                W = (w >> 21) & 1
                L = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                imm8 = ((w >> 4) & 0xF0) | (w & 0xF)
                base = self.r[rn] if rn != 15 else pc + 8
                off = imm8 if U else -imm8
                addr = (base + off) & 0xFFFFFFFF if P else base
                if L:
                    self.r[rd] = self.rh(addr)
                else:
                    self.wh(addr, self.r[rd])
                if not P or W:
                    self.r[rn] = (base + off) & 0xFFFFFFFF
                continue

            if (w & 0x0C000000) == 0x04000000:
                I = (w >> 25) & 1
                P = (w >> 24) & 1
                U = (w >> 23) & 1
                B = (w >> 22) & 1
                W = (w >> 21) & 1
                L = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                base = self.r[rn] if rn != 15 else pc + 8
                if I == 0:
                    off = w & 0xFFF
                else:
                    rm = w & 0xF
                    sh_amt = (w >> 7) & 0x1F
                    sh_ty = (w >> 5) & 3
                    val = self.r[rm]
                    if sh_ty == 0:
                        off = (val << sh_amt) & 0xFFFFFFFF
                    else:
                        raise NotImplementedError(f"LDR/STR reg shift {w:#010x}")
                if U == 0:
                    off = -off
                addr = (base + off) & 0xFFFFFFFF if P else base
                if L:
                    self.r[rd] = self.rb(addr) if B else self.rw(addr)
                else:
                    if B:
                        self.wb(addr, self.r[rd])
                    else:
                        self.ww(addr, self.r[rd])
                if not P or W:
                    self.r[rn] = (base + off) & 0xFFFFFFFF
                continue

            if (w & 0x0C000000) == 0x00000000:
                I = (w >> 25) & 1
                op = (w >> 21) & 0xF
                S = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                if I:
                    imm8 = w & 0xFF
                    rot = ((w >> 8) & 0xF) * 2
                    op2 = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
                else:
                    rm = w & 0xF
                    sh_amt = (w >> 7) & 0x1F
                    sh_ty = (w >> 5) & 3
                    val = self.r[rm]
                    if sh_ty == 0:
                        op2 = (val << sh_amt) & 0xFFFFFFFF
                    elif sh_ty == 1:
                        op2 = (val >> (sh_amt or 32)) & 0xFFFFFFFF
                    else:
                        raise NotImplementedError(f"DP shift {w:#010x}")
                a = self.r[rn] if rn != 15 else pc + 8
                if op == 0x0:
                    res = a & op2
                    self.r[rd] = res
                    if S:
                        self.set_nz(res)
                elif op == 0x2:
                    res = self.sub_flags(a, op2) if S else (a - op2) & 0xFFFFFFFF
                    self.r[rd] = res
                elif op == 0x4:
                    res = self.add_flags(a, op2) if S else (a + op2) & 0xFFFFFFFF
                    self.r[rd] = res
                elif op == 0xA:
                    self.sub_flags(a, op2)
                elif op == 0xC:
                    res = (a | op2) & 0xFFFFFFFF
                    self.r[rd] = res
                    if S:
                        self.set_nz(res)
                elif op == 0xD:
                    self.r[rd] = op2
                    if S:
                        self.set_nz(op2)
                else:
                    raise NotImplementedError(f"DP op {op:#x} at {pc:#x}: {w:#010x}")
                continue

            raise NotImplementedError(f"Unhandled ARM inst at {pc:#x}: {w:#010x}")
        return steps


def encode_wf_cat_frame(seq: int, freq_hz: int, span_idx: int, mode_char: str, bins400: bytes) -> bytes:
    """MAIN-side WF...; CAT-1 wire encoder (416 bytes, pure 6-bit printable ASCII 0x3E..0x7D '>..}',
    zero ';', 100% lossless ASCII & UTF-8 through Node/TS/Rust/WebSocket/CAT parsers)."""
    assert len(bins400) == 400
    assert len(mode_char) == 1 and 0x30 <= ord(mode_char) <= 0x5A
    freq_clamped = freq_hz if 0 <= freq_hz <= 999_999_999 else 0
    hdr = f"WF{seq:02X}{freq_clamped:09d}{span_idx & 0xF:01X}{mode_char}".encode("ascii")  # 15 bytes
    # Invert (255=floor -> 0, 0=peak -> 255), quantize to 6-bit (0..63), offset by 0x3E ('>') -> 0x3E..0x7D
    body = bytes(0x3E + ((255 - b) >> 2) for b in bins400)  # 400 bytes
    frame = hdr + body + b";"  # 416 bytes total
    assert len(frame) == 416
    assert frame.count(b";") == 1 and frame.endswith(b";")
    frame.decode("utf-8")  # guaranteed valid pure ASCII/UTF-8!
    return frame


def encode_scope_wire(seq: int, bins800: bytes) -> bytes:
    """Reference model of the 403-byte `0xEF` frame the DISPLAY cave emits.

    `bins800` are the 800 visible scope pixels (inverted: 255 = floor). Every byte after the
    leading 0xEF is `WIRE_SAFE_BASE | v` with v 6-bit, so it lies in 0x80..0xBF.
    """
    if len(bins800) != 800:
        raise ValueError(f"need 800 source pixels, got {len(bins800)}")
    body = bytes([WIRE_SAFE_BASE | (seq & 0x3F)])
    body += bytes(WIRE_SAFE_BASE + (min(bins800[2 * i], bins800[2 * i + 1]) >> 2) for i in range(400))
    head = bytes([SCOPE_UART_OPCODE]) + body
    return head + bytes([WIRE_SAFE_BASE | (sum(head) & 0x3F)])


def validate_scope_wire(wire: bytes) -> tuple[int, bytes]:
    """Validate a 403-byte `0xEF` frame exactly as the MAIN RX hook does.

    Returns (seq6, levels) where levels are the 400 6-bit peak levels (0 = strongest, 63 = floor).
    Raises ValueError on a wrong length/opcode, an out-of-range byte, or a bad check byte.
    """
    if len(wire) != SCOPE_WIRE_LEN or wire[0] != SCOPE_UART_OPCODE:
        raise ValueError("not a 403-byte 0xEF scope frame")
    if any((b & WIRE_SAFE_MASK) != WIRE_SAFE_BASE for b in wire[1:]):
        raise ValueError("scope frame byte outside 0x80..0xBF")
    if (WIRE_SAFE_BASE | (sum(wire[:402]) & 0x3F)) != wire[402]:
        raise ValueError("scope frame check byte mismatch")
    return wire[1] & 0x3F, bytes(b & 0x3F for b in wire[2:402])


def decode_wf_cat_frame(frame: bytes) -> dict:
    assert frame.startswith(b"WF") and frame.endswith(b";") and len(frame) == 416
    text = frame.decode("ascii")
    raw = frame[15:415]
    assert all(0x3E <= b <= 0x7D for b in raw), "Invalid 6-bit ASCII bin byte"
    bins_6bit = [b - 0x3E for b in raw]
    return {
        "seq": int(text[2:4], 16),
        "freq_hz": int(text[4:13]),
        "span_idx": int(text[13:14], 16),
        "mode_char": text[14:15],
        "bins": bins_6bit,
    }


def install_display_nonblock_stubs(emu: MiniARMv7Emu, enqueued_out: list, *, sem_id: int = 7, mtx_id: int = 11, mbx_id: int = 19) -> dict:
    """Install faithful uITRON non-blocking kernel stubs matching DISPLAY V01.10 RAM layout."""
    UART_BASE = 0x608AF3C0
    UART_CTX = UART_BASE + 0x8210
    POOL = UART_CTX + 0x8118
    FAKE_SLOT = 0x60900000

    emu.ww(RAM_UART_MGR + 0x30, UART_BASE)
    emu.ww(RAM_UART_MGR + 0x20, sem_id)
    emu.ww(RAM_UART_MGR + 0x1C, 0)         # 3ms TX pacing countdown idle
    emu.wb(RAM_UART_MGR + 5, 0)            # ACK-wait flag untouched
    emu.wb(RAM_UART_PAUSE_FLAG, 0)
    emu.wh(RAM_SCIF5_TX_CTX + 0x20, 0)
    emu.ww(POOL + 0x84, mtx_id)
    emu.ww(POOL + 4, FAKE_SLOT)            # pool slot[0]
    emu.ww(UART_CTX + 0x81A0, mbx_id)

    state = {
        "copy_850": 0,
        "sem_busy": False,
        "mtx_busy": False,
        "sem_held": False,
        "mtx_held": False,
        "sem_acquires": 0,
        "sem_releases": 0,
        "mtx_acquires": 0,
        "mtx_releases": 0,
        "snd_mbx_calls": 0,
        "pacing_at_send": None,
        "on_sem_acquire": None,       # test hook: runs while the cave holds the pacing sem
        "rx_cont": 0,
    }

    def hook_copy_850(e):
        state["copy_850"] += 1
        e.r[15] = e.r[14]

    def hook_twai_sem(e):
        assert e.r[0] == sem_id, f"Wrong sem_id: {e.r[0]}"
        assert e.r[1] == 0, f"CRITICAL: twai_sem called with blocking timeout {e.r[1]} (must be TMO_POL=0)!"
        if state["sem_busy"]:
            e.r[0] = (-50) & 0xFFFFFFFF  # E_TMOUT
        else:
            assert not state["sem_held"], "Double-acquire of pacing semaphore!"
            state["sem_held"] = True
            state["sem_acquires"] += 1
            if state["on_sem_acquire"]:
                state["on_sem_acquire"](e)
            e.r[0] = 0  # E_OK
        e.r[15] = e.r[14]

    def hook_sig_sem(e):
        assert e.r[0] == sem_id and state["sem_held"], "sig_sem without holding sem!"
        state["sem_held"] = False
        state["sem_releases"] += 1
        e.r[0] = 0
        e.r[15] = e.r[14]

    def hook_tloc_mtx(e):
        assert e.r[0] == mtx_id, f"Wrong mtx_id: {e.r[0]}"
        assert e.r[1] == 0, f"CRITICAL: tloc_mtx called with blocking timeout {e.r[1]} (must be TMO_POL=0)!"
        if state["mtx_busy"]:
            e.r[0] = (-50) & 0xFFFFFFFF  # E_TMOUT
        else:
            assert not state["mtx_held"], "Double-acquire of pool mutex!"
            state["mtx_held"] = True
            state["mtx_acquires"] += 1
            e.r[0] = 0  # E_OK
        e.r[15] = e.r[14]

    def hook_unl_mtx(e):
        assert e.r[0] == mtx_id and state["mtx_held"], "unl_mtx without holding mtx!"
        state["mtx_held"] = False
        state["mtx_releases"] += 1
        e.r[0] = 0
        e.r[15] = e.r[14]

    def hook_pool_next(e):
        assert e.r[0] == POOL and state["mtx_held"], "pool_next called without holding pool mutex!"
        e.r[0] = 0  # slot index 0 -> FAKE_SLOT
        e.r[15] = e.r[14]

    def hook_snd_mbx(e):
        assert e.r[0] == mbx_id, f"Wrong mbx_id: {e.r[0]}"
        assert not state["sem_held"] and not state["mtx_held"], "snd_mbx must run with NO pacing sem and NO pool mtx held!"
        state["pacing_at_send"] = e.rw(RAM_UART_MGR + 0x1C)
        pkt = e.r[1]
        tag = e.rh(pkt + 4)
        wire_len = e.rh(pkt + 6)
        wire = e.read_bytes(pkt + 8, wire_len)
        state["snd_mbx_calls"] += 1
        enqueued_out.append((tag, wire_len, wire))
        e.r[0] = 0
        e.r[15] = e.r[14]

    def hook_rx_cont(e):
        state["rx_cont"] += 1
        e.r[0] = 99
        e.r[4] = e.rw(e.r[13])
        e.r[5] = e.rw(e.r[13] + 4)
        e.r[6] = e.rw(e.r[13] + 8)
        e.r[15] = e.rw(e.r[13] + 12)
        e.r[13] += 16

    emu.hooks[ADDR_COPY_850_TO_SPI] = hook_copy_850
    emu.hooks[ADDR_TWAI_SEM] = hook_twai_sem
    emu.hooks[ADDR_SIG_SEM] = hook_sig_sem
    emu.hooks[ADDR_TLOC_MTX] = hook_tloc_mtx
    emu.hooks[ADDR_UNL_MTX] = hook_unl_mtx
    emu.hooks[ADDR_POOL_NEXT] = hook_pool_next
    emu.hooks[ADDR_SND_MBX] = hook_snd_mbx
    emu.hooks[ADDR_UART_RX_CONT] = hook_rx_cont
    return state


def main():
    if not __debug__:
        # The self-tests use assert (some with side effects); -O would skip them and report a false PASS.
        sys.exit("error: run without -O; the verification steps rely on assert and would be skipped")
    import argparse
    ap = argparse.ArgumentParser(description="FTX-1 DISPLAY V01.10 Path-A patcher & ARMv7-A emulator self-test")
    ap.add_argument("--main", default=None, help="Path to stock FTX-1_MAIN_V0113.SFL")
    ap.add_argument("--display", default=None, help="Path to stock FTX-1_DISPLAY_V0110.SFL")
    args = ap.parse_args()
    main_path = args.main or ("firmware/FTX-1_MAIN_V0113.SFL" if os.path.exists("firmware/FTX-1_MAIN_V0113.SFL") else "ftx1/firmware/FTX-1_MAIN_V0113.SFL")
    disp_path = args.display or ("firmware/FTX-1_DISPLAY_V0110.SFL" if os.path.exists("firmware/FTX-1_DISPLAY_V0110.SFL") else "ftx1/firmware/FTX-1_DISPLAY_V0110.SFL")
    with open(main_path, "rb") as f:
        main_sfl = f.read()
    with open(disp_path, "rb") as f:
        disp_sfl = f.read()
    key = recover_key_from_main_sfl(main_sfl)
    disp_hdr, disp_bin = decode_sfl(disp_sfl, key, validate=True)

    patched, meta = build_display_patch(disp_bin)
    print("=== Assembled & Applied Non-Blocking 0xEF DISPLAY V01.10 Patch ===")
    print(f"  Cave @ {meta['cave_addr']:#010x}: {meta['cave_len']} / {ADDR_CAVE_END - ADDR_CAVE_START} bytes used "
          f"(ends {meta['cave_addr'] + meta['cave_len']:#010x} <= {ADDR_CAVE_END:#010x}; "
          f"hook_rx_f3 @ {meta['hook_rx_f3_addr']:#010x})")
    check_only_declared_changes(disp_bin, bytes(patched), meta["regions"], kind="PC")
    print("  Declared PC regions: " + ", ".join(f"[{lo:#010x},{hi:#010x})" for lo, hi in meta["regions"]))

    patched_sfl = encode_sfl(disp_hdr, bytes(patched), key, validate=True)
    assert len(patched_sfl) == len(disp_sfl), "Patched SFL length changed!"
    # Verify stock uart_send_pkt (0x60414694) is 100% UNMODIFIED!
    assert patched[ADDR_UART_SEND_PKT - DBASE : 0x604146A0 - DBASE] == disp_bin[ADDR_UART_SEND_PKT - DBASE : 0x604146A0 - DBASE]
    print(f"  Patched SFL size={len(patched_sfl)} (exact match, PC validated, stock uart_send_pkt untouched).")

    # Poison uninitialized RAM with 0xA5 to prove cold-boot magic safety!
    emu = MiniARMv7Emu(bytes(patched), DBASE, default_ram_byte=0xA5)
    demo_800 = disp_bin[ADDR_DEMO_TRACE_800 - DBASE : ADDR_DEMO_TRACE_800 - DBASE + 800]
    emu.write_bytes(RAM_SCOPE_VISIBLE, demo_800)
    enqueued: list = []
    st = install_display_nonblock_stubs(emu, enqueued)

    # TEST 1: Cold boot with 0xA5-poisoned RAM -> magic mismatch -> 0 UART TX, r4-r11 preserved!
    saved_init = [0x11111111 + i for i in range(8)]
    for i, v in enumerate(saved_init):
        emu.r[4 + i] = v
    emu.ww(RAM_RSPI2_STATS + 0x18, 1)
    emu.run_call(ADDR_CAVE_START)
    assert st["copy_850"] == 1 and len(enqueued) == 0 and not st["sem_held"] and not st["mtx_held"]
    assert [emu.r[4 + i] for i in range(8)] == saved_init
    print("  [PASS] Test 1: 0xA5-poisoned cold boot -> magic guard kept OFF, stock RSPI0 ran, r4-r11 preserved.")

    # TEST 2: 0xF3 RX hook (stock passthrough, partial clears *out_entry, bad sum, rate>9 rejected, valid rate=2)
    RX_BUF = 0x60901000
    OUT_ENTRY = 0x60902000
    emu.ww(OUT_ENTRY, 0xCAFEBABE)
    emu.write_bytes(RX_BUF, b"\x62\x01\x02")
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert st["rx_cont"] == 1 and emu.r[0] == 99

    emu.ww(OUT_ENTRY, 0xCAFEBABE)
    emu.write_bytes(RX_BUF, bytes([0xF3, 0x02]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 2, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert emu.r[0] == 0 and emu.rw(OUT_ENTRY) == 0

    emu.write_bytes(RX_BUF, bytes([0xF3, 0x02, 0x00]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert emu.r[0] == 3 and emu.rw(RAM_STATE_BASE + 8) != STATE_MAGIC

    emu.write_bytes(RX_BUF, bytes([0xF3, 0x0A, (0xF3 + 0x0A) & 0xFF]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert emu.r[0] == 3 and emu.rw(RAM_STATE_BASE + 8) != STATE_MAGIC

    emu.write_bytes(RX_BUF, bytes([0xF3, 0x02, (0xF3 + 2) & 0xFF]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert emu.r[0] == 3 and emu.rw(RAM_STATE_BASE + 8) == STATE_MAGIC and emu.rb(RAM_STATE_BASE) == 2 and emu.rb(RAM_STATE_BASE + 1) == 0
    print("  [PASS] Test 2: 0xF3 RX hook (stock passthrough, *out_entry cleared, bad sum, rate>9 rejected, valid init+rate=2).")

    # TEST 3: Non-blocking contention & safety guards (fwupdate pause, pacing sem busy, pool mtx busy,
    #         3ms pacing countdown active, SCIF5 busy) — ALL drop without blocking & leave locks balanced!
    #         A due sweep that is dropped is NOT consumed (last_fc unchanged -> retried next pass).
    #         Only the pool-mutex drop happens after the reservation, so only it leaves +0x1C=3
    #         (cleared by the pacer task in firmware; reset by hand here). There is no unlocked
    #         pre-check: every guard after the pause flag is evaluated under the semaphore.
    # Set rate_div = 1 temporarily to exercise every contention path cleanly
    emu.wb(RAM_STATE_BASE, 1)
    fc = 10
    for desc, setup, cleanup, pacing_after in [
        ("fwupdate pause", lambda: emu.wb(RAM_UART_PAUSE_FLAG, 1), lambda: emu.wb(RAM_UART_PAUSE_FLAG, 0), 0),
        ("pacing sem busy (TMO_POL=0)", lambda: st.__setitem__("sem_busy", True), lambda: st.__setitem__("sem_busy", False), 0),
        ("3ms pacing countdown != 0", lambda: emu.ww(RAM_UART_MGR + 0x1C, 3), lambda: None, 3),
        ("SCIF5 TX ring busy", lambda: emu.wh(RAM_SCIF5_TX_CTX + 0x20, 12), lambda: emu.wh(RAM_SCIF5_TX_CTX + 0x20, 0), 0),
        ("pool mutex busy (TMO_POL=0)", lambda: st.__setitem__("mtx_busy", True), lambda: st.__setitem__("mtx_busy", False), 3),
        # A stock producer sets pacing / fills SCIF5 just before our twai_sem returns: the check
        # under the semaphore must catch it (sem acquired AND released, no reservation).
        ("pacing set while acquiring sem (check under sem)",
         lambda: st.__setitem__("on_sem_acquire", lambda e: e.ww(RAM_UART_MGR + 0x1C, 2)),
         lambda: st.__setitem__("on_sem_acquire", None), 2),
        ("SCIF5 filled while acquiring sem (check under sem)",
         lambda: st.__setitem__("on_sem_acquire", lambda e: e.wh(RAM_SCIF5_TX_CTX + 0x20, 5)),
         lambda: (st.__setitem__("on_sem_acquire", None), emu.wh(RAM_SCIF5_TX_CTX + 0x20, 0)), 0),
    ]:
        fc += 1
        emu.ww(RAM_RSPI2_STATS + 0x18, fc)
        last_fc_before = emu.rw(RAM_STATE_BASE + 4)
        setup()
        emu.run_call(ADDR_CAVE_START)
        cleanup()
        assert len(enqueued) == 0, f"{desc} should have suppressed TX"
        assert not st["sem_held"] and not st["mtx_held"], f"{desc} leaked a lock!"
        assert st["sem_acquires"] == st["sem_releases"] and st["mtx_acquires"] == st["mtx_releases"]
        assert emu.rw(RAM_STATE_BASE + 4) == last_fc_before, f"{desc} consumed the sweep"
        assert emu.rw(RAM_UART_MGR + 0x1C) == pacing_after, f"{desc}: unexpected pacing reservation"
        emu.ww(RAM_UART_MGR + 0x1C, 0)  # pacer task drains any reservation
    # Every case except the pause flag and sem-busy acquires (and releases) the semaphore:
    # pacing, SCIF5, mtx busy and the two acquire-time cases.
    assert st["sem_acquires"] == st["sem_releases"] == 5 and st["mtx_acquires"] == 0, st
    # Restore rate_div = 2, div_cnt = 0
    emu.wb(RAM_STATE_BASE, 2)
    emu.wb(RAM_STATE_BASE + 1, 0)
    print("  [PASS] Test 3: All 7 non-blocking guards (pause, sem TMO_POL=0, pacing, SCIF5, mtx TMO_POL=0, "
          "pacing/SCIF5 set while acquiring sem) drop cleanly with balanced locks; sweep not consumed.")

    # TEST 4 & 5: Duplicate suppression + rate_div=2 + 403-byte dedicated `0xEF` frame + pacing `[+0x1C]=3`
    #             reserved under the semaphore before the build (still set when snd_mbx runs).
    emu.ww(RAM_RSPI2_STATS + 0x18, 100)
    emu.run_call(ADDR_CAVE_START)
    assert len(enqueued) == 0
    emu.run_call(ADDR_CAVE_START)  # duplicate fc=100
    assert len(enqueued) == 0
    emu.ww(RAM_RSPI2_STATS + 0x18, 101)
    sp_start = 0x606DC000
    emu.run_call(ADDR_CAVE_START, sp=sp_start)
    max_stack_used = sp_start - emu.min_sp
    assert len(enqueued) == 1
    assert not st["sem_held"] and not st["mtx_held"]
    assert emu.rw(RAM_UART_MGR + 0x1C) == 3, "3ms pacing reservation not written!"
    assert st["pacing_at_send"] == 3, "pacing reservation must already be in place at snd_mbx"
    tag, wire_len, wire = enqueued[0]
    assert tag == 0x00AA and wire_len == SCOPE_WIRE_LEN and len(wire) == 403
    assert wire[0] == SCOPE_UART_OPCODE and wire[1] == WIRE_SAFE_BASE  # seq 0
    assert wire[402] == WIRE_SAFE_BASE | (sum(wire[:402]) & 0x3F)
    assert all(WIRE_SAFE_BASE <= b <= 0xBF for b in wire[1:]), "wire byte outside the safe range"
    assert emu.rb(RAM_UART_MGR + 5) == 0
    expected_400 = bytes(min(demo_800[2 * i], demo_800[2 * i + 1]) for i in range(400))
    assert wire[2:402] == bytes(WIRE_SAFE_BASE + (b >> 2) for b in expected_400)
    assert wire == encode_scope_wire(0, demo_800)
    seq6, levels = validate_scope_wire(wire)
    assert seq6 == 0 and levels == bytes(b >> 2 for b in expected_400)
    print(f"  [PASS] Test 4-5: Emitted 403-byte dedicated 0xEF frame (check=0x{wire[402]:02X}, all bytes after 0xEF "
          f"in 0x80..0xBF, pacing reserved=3 before send, ACK-wait=0, max_stack={max_stack_used}/2048 B, "
          f"400 peak-hold bins exact).")

    # TEST 6: 0xF3 0x00 disables cleanly
    emu.ww(RAM_UART_MGR + 0x1C, 0)
    emu.write_bytes(RX_BUF, bytes([0xF3, 0x00, 0xF3]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    emu.ww(RAM_RSPI2_STATS + 0x18, 199)
    emu.run_call(ADDR_CAVE_START)
    assert len(enqueued) == 1
    print("  [PASS] Test 6: 0xF3 0x00 disables streaming cleanly.")

    # TEST 7: Pure printable ASCII/UTF-8 416-byte WF...; frame
    # The CAT frame is defined on the raw 8-bit peak bins; MAIN produces the same body from the
    # 6-bit wire bins as 0xFD - w == 0x3E + (63 - (w & 0x3F)) (byte-identical to the old encoding).
    cat_frame = encode_wf_cat_frame(seq=seq6, freq_hz=14074000, span_idx=6, mode_char="2", bins400=expected_400)
    assert cat_frame[15:415] == bytes(0xFD - w for w in wire[2:402]), "MAIN 0xFD-w mapping != CAT encoder"
    decoded = decode_wf_cat_frame(cat_frame)
    assert decoded["freq_hz"] == 14074000 and decoded["mode_char"] == "2" and len(decoded["bins"]) == 400
    assert decoded["seq"] == 0
    print(f"  [PASS] Test 7: Pure ASCII/UTF-8 CAT-1 WF frame ({len(cat_frame)} B, 0 internal ';', "
          f"6-bit signal range {min(decoded['bins'])}..{max(decoded['bins'])}/63).")

    # Shared setup for Tests 8-9: re-enable streaming at rate_div=1 (every new sweep is due),
    # pacing idle, and observe every source-bin read the cave makes.
    emu.write_bytes(RX_BUF, bytes([0xF3, 0x01, 0xF4]))
    emu.r[0], emu.r[1], emu.r[2], emu.r[3] = 0, RX_BUF, 3, OUT_ENTRY
    emu.run_call(ADDR_UART_RX_PARSE)
    assert emu.rb(RAM_STATE_BASE) == 1
    emu.ww(RAM_UART_MGR + 0x1C, 0)
    orig_rb = emu.rb  # bound method; instance attribute below shadows it for rw/rh/ldrb alike

    # TEST 8 (F2 seqlock): the RSPI2 ISR callback (0x60444FC0) fires mid-build -- it bumps fc and
    # rewrites the source bins. The torn frame MUST be discarded: no snd_mbx, sem/mtx balanced,
    # last_fc/div_cnt/seq unchanged. The pacing reservation stands (the pacer task decrements it,
    # 0x6041461C..0x60414624). After the pacer clears it, the next pass sends the NEW sweep intact.
    sweep_b = bytes((0x10 + (i * 7)) & 0xFF for i in range(800))
    isr = {"fired": False}

    def rb_isr_mid_build(addr):
        if addr == RAM_SCOPE_VISIBLE + 400 and not isr["fired"]:
            isr["fired"] = True
            emu.ww(RAM_RSPI2_STATS + 0x18, 501)          # 0x60444FD8..E0: fc++ first...
            for i, b in enumerate(sweep_b):              # ...then memcpy over 0x60970A9F (+25)
                emu.ram[RAM_SCOPE_VISIBLE + i] = b
        return orig_rb(addr)

    emu.write_bytes(RAM_SCOPE_VISIBLE, demo_800)
    emu.ww(RAM_RSPI2_STATS + 0x18, 500)
    n_before = len(enqueued)
    last_fc_before = emu.rw(RAM_STATE_BASE + 4)
    seq_before = emu.rb(RAM_STATE_BASE + 2)
    div_before = emu.rb(RAM_STATE_BASE + 1)
    emu.rb = rb_isr_mid_build
    try:
        emu.run_call(ADDR_CAVE_START)
    finally:
        del emu.rb
    assert isr["fired"], "Test harness never reached the mid-build read"
    assert len(enqueued) == n_before, "CRITICAL F2: torn frame (two sweeps mixed) was sent!"
    assert not st["sem_held"] and not st["mtx_held"]
    assert st["sem_acquires"] == st["sem_releases"] and st["mtx_acquires"] == st["mtx_releases"]
    assert emu.rw(RAM_STATE_BASE + 4) == last_fc_before, "last_fc must stay unchanged on discard"
    assert emu.rb(RAM_STATE_BASE + 2) == seq_before, "seq must not advance for a discarded frame"
    assert emu.rb(RAM_STATE_BASE + 1) == div_before, "div_cnt must stay unchanged on discard"
    assert emu.rw(RAM_UART_MGR + 0x1C) == 3, "reservation should stand until the pacer clears it"
    emu.ww(RAM_UART_MGR + 0x1C, 0)  # pacer task decrements +0x1C 3 -> 0 (0x60414604..0x60414624)
    emu.run_call(ADDR_CAVE_START)   # retry: fc=501 still != last_fc
    assert len(enqueued) == n_before + 1
    _tag, _wl, retry_wire = enqueued[-1]
    assert retry_wire[1] == WIRE_SAFE_BASE | (seq_before & 0x3F), "retried frame must reuse the un-advanced seq"
    assert retry_wire == encode_scope_wire(seq_before, sweep_b)
    validate_scope_wire(retry_wire)
    assert emu.rw(RAM_STATE_BASE + 4) == 501
    assert emu.rb(RAM_STATE_BASE + 2) == (WIRE_SAFE_BASE | (seq_before & 0x3F)) + 1
    print("  [PASS] Test 8: fc changed mid-build -> frame discarded (no snd_mbx, locks balanced, "
          "last_fc/seq/div_cnt unchanged); retry sent the new sweep intact.")

    # TEST 9 (F3): pacing semaphore AND pool mutex are both free during the 400-iteration build loop,
    # and the pacing reservation (+0x1C=3) is already in place before the first source read.
    reads = []

    def rb_watch_build(addr):
        if RAM_SCOPE_VISIBLE <= addr < RAM_SCOPE_VISIBLE + 800:
            reads.append((st["sem_held"], st["mtx_held"], emu.rw(RAM_UART_MGR + 0x1C)))
        return orig_rb(addr)

    emu.ww(RAM_UART_MGR + 0x1C, 0)
    emu.ww(RAM_RSPI2_STATS + 0x18, 502)
    n_before = len(enqueued)
    emu.rb = rb_watch_build
    try:
        emu.run_call(ADDR_CAVE_START)
    finally:
        del emu.rb
    assert len(enqueued) == n_before + 1 and len(reads) == 800
    validate_scope_wire(enqueued[-1][2])
    assert all(not s for s, _m, _p in reads), "CRITICAL F3: pacing semaphore held across the build loop!"
    assert all(not m for _s, m, _p in reads), "pool mutex held across the build loop!"
    assert all(p == 3 for _s, _m, p in reads), "pacing reservation must precede the build"
    assert st["sem_acquires"] == st["sem_releases"] and st["mtx_acquires"] == st["mtx_releases"]
    print("  [PASS] Test 9: pacing sem + pool mtx free for all 800 source reads; reservation (+0x1C=3) "
          "made before the build.")

    # TEST 10 (F1): adversarial source pixels (all strongest 0x00, all floor 0xFF, every value 0..255)
    # and seq wrap (counter 0xFF -> wire 0xBF, then 0x80): every emitted byte after 0xEF stays in
    # 0x80..0xBF and the cave output equals the reference encoder bit for bit.
    every = bytes(range(256)) * 3 + bytes(range(32))
    fc = 600
    for name, src, seq_ctr in [("all 0x00", bytes(800), 0xFF), ("all 0xFF", b"\xff" * 800, None),
                               ("every value", every, None), ("every value, reversed", every[::-1], None)]:
        if seq_ctr is not None:
            emu.wb(RAM_STATE_BASE + 2, seq_ctr)
        seq_in = emu.rb(RAM_STATE_BASE + 2)
        emu.write_bytes(RAM_SCOPE_VISIBLE, src)
        emu.ww(RAM_UART_MGR + 0x1C, 0)
        fc += 1
        emu.ww(RAM_RSPI2_STATS + 0x18, fc)
        n_before = len(enqueued)
        emu.run_call(ADDR_CAVE_START)
        assert len(enqueued) == n_before + 1, name
        w = enqueued[-1][2]
        assert w == encode_scope_wire(seq_in, src), name
        assert all(WIRE_SAFE_BASE <= b <= 0xBF for b in w[1:]), name
        validate_scope_wire(w)
    assert enqueued[-4][2][1] == 0xBF and enqueued[-3][2][1] == 0x80, "seq must wrap 0x3F -> 0x00"
    assert not st["sem_held"] and not st["mtx_held"]
    print("  [PASS] Test 10: all-min / all-max / every-value pixels and seq wrap 0x3F->0x00 encode in 0x80..0xBF "
          "and match the reference encoder.")
    print("\nALL 10 NON-BLOCKING 0xEF DISPLAY V01.10 TESTS PASSED.")


if __name__ == "__main__":
    main()
