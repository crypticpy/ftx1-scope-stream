# Integration Guide for FTX-1 Firmware Mod Maintainers & AI Coding Agents

This document is a compact, machine-friendly technical specification for integrating the **Path-A Wideband Scope Stream (`WF`)** as an optional add-on patch into existing FTX-1 firmware mods (`SQ9PD`, `WG3U`, `BI7KGD`, `BD8DIN`, etc.) — whether integrated by hand or by an AI coding agent.

---

## 1. Base Firmware Versions

- **MAIN:** Stock `FTX-1_MAIN_V0113.SFL` (Renesas RX65N, 1.5 MB flash `0xFFE80000..0xFFFFFFFF`, `PCLKB = 60 MHz`, Motorola S-record `MC` payload).
- **DISPLAY:** Stock `FTX-1_DISPLAY_V0110.SFL` (Renesas RZ/A1H Cortex-A9, linked at `0x60400000`, raw ARM A32 `PC` payload).
- Both patch generators (`tools/ftx1_scope_proto.py` and `tools/ftx1_main_proto.py`) verify exact stock prologues and assert that **only** the declared regions below differ from stock before emitting an `.SFL`.

---

## 2. Exact Patch Footprint & Conflict-Check Matrix

### DISPLAY V01.10 (`PC` image) — 4 Declared Regions + 20 B RAM

| # | Address Range | Size | Purpose | Relocatable? |
|---|---|---:|---|---|
| 1 | `0x60410424..0x60410428` | 4 B | `BL` hook inside `spi_slave_task` (immediately after RSPI0 850 B copy) | Fixed hook site (chainable) |
| 2 | `0x604104F8..0x6041072C` | 564 B | Code cave (`hook_spi_scope` + `hook_rx_f3`) | **Yes** — move `ADDR_CAVE_START` to any 568 B 4-byte-aligned free space within ±32 MB `BL` reach |
| 3 | `0x604C987C..0x604C9880` | 4 B | `BL` hook in `SCIF5` RX dispatcher for 3-byte `0xF3` control packet | Fixed hook site (chainable: passes all non-`0xF3` packets straight through) |
| 4 | `0x604D1048..0x604D104C` | 4 B | `spi_slave_task` `t_ctsk.stksz` (`0x100 → 0x800`, 2048 B from RTOS heap) | Fixed (only needed if `stksz < 0x400`) |
| RAM | `0x606C8000..0x606C8014` | 20 B | Cold-boot magic (`0x57463031`), `rate_div`, `div_cnt`, `seq`, `last_fc` | **Yes** — move `RAM_WF_STATE` to any unused 20 B uncached SRAM slot |

- **Stock DISPLAY symbols used (read-only, untouched):**
  - Live 850 B RF scope buffer: `0x60970A9F` (visible 800 pixels at `+0x19` = `0x60970AB8`), sweep frame counter checked before/after read (seqlock discard on tear).
  - Non-blocking uITRON TX (`TMO_POL=0`): `twai_sem` (`0x6047BE8C`), `sig_sem` (`0x6047C154`), `tloc_mtx` (`0x6047B160`), `unl_mtx` (`0x6047B460`), `snd_mbx` (`0x6047A5E8`), pool index `0x604CF570`, pacing struct `0x607C02B8`. Stock `uart_send_pkt` (`0x6041464C`) is **unmodified**.

### MAIN V01.13 (`MC` image) — 6 Declared Regions + 448 B RAM

| # | Address Range | Size | Purpose | Relocatable? |
|---|---|---:|---|---|
| 1 | `0xFFEA2664..0xFFEA266A` | 6 B | `SCI1` RX ISR (`0xFFEA2531`) per-byte `0xEF` self-resyncing framer | Fixed hook site (chainable) |
| 2 | `0xFFEA292B..0xFFEA292F` | 4 B | `SCI1` RX ISR length clamp (`<= 0x405` = 1,029 B slot cap) | Fixed safety hook (strictly improves stock ISR safety) |
| 3 | `0xFFEA93FF..0xFFEA9408` | 9 B | CAT dispatcher not-found path (`WF` command handler); leaves primary/secondary CAT tables & `DGDP;` 100% stock | Fixed hook site (chainable with other custom CAT commands on the not-found path) |
| 4 | `0xFFED4D98..0xFFED4D9C` | 4 B | `SCI1` packet RX dispatcher hook for `0xEF` frames | Fixed hook site (chainable; non-`0xEF` passes through untouched) |
| 5 | `0xFFF3E52E..0xFFF3E536` | 8 B | `SCI0` (`CAT-2`) flush hook — arbitrates dedicated 416 B `WF` buffer with strict stock-CAT priority + anti-starvation yield (`0xFFF3DB31`) | Fixed hook site |
| 6 | `0xFFF87E00..0xFFF882A4` | 1,188 B | RXv2 code cave in unused flash tail (`0xFFF87E00..0xFFFFFFFF`) | **Yes** — move `CAVE_ADDR` to any 1.2 KB free flash block (`0xFFE80000..0xFFFFFFFF`) |
| RAM | `0x0083C000..0x0083C1BF` | 448 B | 32 B `RAM_WF_STATE` + 416 B isolated `RAM_WF_TX_BUF` (`0x0083C020`) | **Yes** — move to any 448 B free upper RAM |

---

## 3. Internal DISPLAY ↔ MAIN UART Protocol (`SCIF5` ↔ `SCI1` @ 345,600 bps)

- **MAIN → DISPLAY control (`0xF3`, 3 bytes):** `[0xF3, rate_div, (0xF3 + rate_div) & 0xFF]`, `rate_div ∈ 0..9` (`0` = OFF). Queued non-blockingly (`wf_f3_pend`) so CAT never stalls on `SCI1`.
- **DISPLAY → MAIN scope frame (`0xEF`, 403 bytes fixed):**
  - Byte `0`: `0xEF` (unused stock opcode — zero collision with `0xF0`/`0xF1`/`0xF2` or option firmware updates).
  - Byte `1`: `0x80 | (seq & 0x3F)` (6-bit counter).
  - Bytes `2..401`: 400 peak-hold bins (`0x80 | (min(pix[2i], pix[2i+1]) >> 2)`).
  - Byte `402`: `0x80 | (sum(bytes[0..401]) & 0x3F)`.
  - **Self-resync invariant:** Every byte after `0xEF` lies in `0x80..0xBF`, which contains zero stock `SCI1` first-byte opcodes and never `0xEF`. A dropped byte cannot forge a stock packet or overrun the 1,029 B RX slot.

---

## 4. Hardware UART Mapping (Confirmed on Real FTX-1 Field)

| Port | USB-C Interface | RX65N UART | Menu (`EX`) | Config Byte |
|---|---|---|---|---|
| **CAT-1** | USB-C Enhanced | `SCI3` (`0x0008A060`) | `EX030105` | `0x1451+0x367F` |
| **CAT-2** | USB-C Standard | **`SCI0` (`0x0008A000`)** | `EX030108` | `0x1451+0x3682` |
| **CAT-3** | Rear TUN/LIN | `SCI2` (`0x0008A040`) | `EX030110` | `0x1451+0x3684` |

`WF` streams exclusively on **`CAT-2` (`SCI0`)**, leaving `CAT-1` (`SCI3`) dedicated to normal CAT traffic. `WF1..9;` are gated on live `SCI0` hardware baud (`>= 37,500` bps).

---

## 5. Step-by-Step Integration Checklist for AI Coding Agents

1. **Conflict scan:** Check your mod's patch table (`PC` DISPLAY and `MC` MAIN byte ranges + scratch RAM) against Section 2 above.
2. **Relocate caves/RAM if overlapping:** Update `ADDR_CAVE_START` / `RAM_WF_STATE` in `tools/ftx1_scope_proto.py` or `CAVE_ADDR` / `RAM_WF_STATE` / `RAM_WF_TX_BUF` in `tools/ftx1_main_proto.py` and re-run the built-in emulators.
3. **Chain shared hook sites if needed:** If your mod also hooks `0xFFEA93FF` (custom CAT commands) or `0x604C987C` (custom `SCIF5` RX opcodes), chain dispatch rather than overwriting.
4. **SFL packaging:** `MAIN` patching appends monotonic 16-byte `S3` records for the cave (`3,243,706 B → 3,247,282 B` — verified accepted by Yaesu's real SD flasher). `DISPLAY` `.SFL` stays exact stock length (`2,896,380 B`).
5. **Run all 4 offline verification suites before emitting combined images:**
   ```bash
   python3 -O tools/sfl_tool.py verify firmware/FTX-1_MAIN_V0113.SFL firmware/FTX-1_DISPLAY_V0110.SFL
   python3 tools/ftx1_scope_proto.py
   python3 tools/ftx1_main_proto.py
   python3 tools/ftx1_wf_monitor.py --mock
   ```
6. **Hardware smoke test:** Set `CAT-2 RATE` (`EX030108`) to `115200bps` on the radio, then run:
   ```bash
   python3 tools/ftx1_wf_monitor.py <CAT-2 port> --baud 115200 --rate 2
   ```
   Verify live spectrum frames on `CAT-2`, simultaneous CAT queries on `CAT-1`, TX auto-pause/resume, and clean `WF0;` teardown.
