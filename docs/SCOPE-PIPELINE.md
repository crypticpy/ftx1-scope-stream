# FTX-1 Scope Data Pipeline: Deep Reverse-Engineering Findings & Blueprint (2026-12-01)

Independent clean-room static analysis and disassembly of stock **MAIN V01.13** (`FTX-1_MAIN_V0113.SFL`, Renesas RX65N/RX651-class, 1.5 MB flash at `0xFFE80000–0xFFFFFFFF`, `PCLKB = 60 MHz`) and **DISPLAY V01.10** (`FTX-1_DISPLAY_V0110.SFL`, Renesas RZ/A1H Cortex-A9, linked at `0x60400000` in the 10 MB uncached internal RAM mirror). Both SFL images were decoded directly from the stock Yaesu files (0 S-record checksum errors across all 67,574 MAIN lines).

---

## Executive Summary

1. **Stock CAT definitively has no scope readout (settled by disassembly).**
   - `DP` (primary index 105) is past the `CMP #0x68` bounds check at `0xFFEA9C67` and always rejects.
   - `SP` (`0xFFEA95A5`) is Yaesu's factory service/EEPROM command (`SPSW`/`SPSR`/`SPDW`/`SPDR`/`SPIR`/`SPW`/`SPR`/`SPM`), not spectrum.
   - `SS` (`0xFFEB6291`) only reads/writes scope configuration bytes in RAM (`0x00001451 + ...`, e.g., `0x00005014`, `0x00005026`, `0x000050F8`).
   - **MAIN never receives RF scope bins in stock firmware.** Scope bins flow directly from SDR/IFDSP into DISPLAY over high-speed SPI DMA (`RSPI2`).

2. **Two concrete ways to get live FTX-1 scope data into Propulse:**
   - **Path A — USB-C Firmware Stream (no hardware mods, works over the stock USB-C cable):**
     The DISPLAY ↔ MAIN internal UART (`SCIF5` ↔ `SCI1`) already runs at **345,600 bps (31.4 kB/s)** with a **4-slot × 1,029-byte** RX buffer in MAIN and a built-in **fire-and-forget opcode bypass** (`0xF0`/`0xF1`) in DISPLAY. We can tap DISPLAY's live 850-byte RF scope buffer (`0x60970A9F`), send a compact fire-and-forget frame (`0xF2`) across `SCIF5` → `SCI1`, and stream it out MAIN's USB-C CAT-1 port (`SCI0`) at **115,200 bps** (400 bins @ 10–20 fps) or an optional **230,400 / 460,800 bps** turbo mode (full 800 bins @ 25–30 fps on the existing CP2105 bridge).
   - **Path B — Stock `RSPI0` Hardware Tap (ZERO firmware changes, ZERO DISPLAY brick risk!):**
     **Major surprise discovery:** stock DISPLAY V01.10 *already* runs an RTOS task (`spi_slave_task` at `0x60410304`) that continuously packages a **4,096-byte SPI slave MISO frame** (`0x603AA800` → `RSPI0`) containing the **live 850-byte RF scope + 600-byte AF-FFT + 314-byte MAIN radio state snapshot**! This is Yaesu's built-in remote/SCU-LAN/external-bus export. It is not wired to USB-C, so it requires checking whether `RSPI0` pins are brought out on the Field's rear SPA-1 dock connector or an internal PCB header. If accessible on the rear dock, a $5 RP2040/FT232H adapter gives full native 850-bin RF + 600-bin AF panadapter data on **100% stock firmware**.

---

## 1. DISPLAY CPU (RZ/A1H) — Complete Scope & Bus Map

- **Link base:** `0x60400000` (image size `0x2C2FBC`, loaded into RZ/A1H uncached RAM mirror `0x60000000–0x609FFFFF`; initial `SP = 0x606DC000`).
- **USB:** DISPLAY has **0 references** to RZ/A1 USB controllers (`USB20_0`/`USB20_1`). USB-C CAT is strictly on MAIN.
- **RTOS task table (`0x604d0db4–0x604d1438`):** `tsc2007`, `audio_codec` (`0x6040829c`), `fwupdate` (`0x6040a670`), `sdmenu` (`0x6040ecb0`), `spi_slave_task` (`0x60410304`), `ad renc` / `detect renc` / `renc`, `GPS`, `key`, `powon`, `uart` (`0x604cd980`, 4 instances), `cmd_interval` (`0x604145f0`), `retry` (`0x604154cc`), `root` (`0x60415fc8`).

### 1.1 RF Band Scope Ingest (`RSPI2` DMA)

| Stage | Address / Register | Details |
|---|---|---|
| Peripheral | `RSPI2` (`0xE800D804`) | Slave/DMA RX from SDR/IFDSP |
| DMA init | `0x60445358` | Configures `0x6A4` (**1,700 bytes** = 2 × 850) DMA transfer into `0x603AFCC0` (getter `0x60444e20`) |
| DMA callback | `0x60444fc0` | Optional center DC-spike blanking at offsets `0x1A8`/`0x1A9` (indices 424–425) when `[0x607c4ff4] & 0x10`; calls `0x60461394` |
| Scope object | `0x609682c0` | C++ `BandScope` singleton; `0x60461394` → `0x604c0b2c` (`update`) |
| **Live 850-byte bin buffer** | **`0x60970A9F`** (`this + 0x87df`) | Getter `0x60461548`. Copied `0x352` (**850 bytes**) on every DMA frame |
| **Visible 800-pixel window** | **`0x60970AB8`** (`this + 0x87f8`) | 25-bin left guard (`0x00..0x18`), **800 visible bins** (`0x19..0x338`), 25-bin right guard (`0x339..0x351`) |
| **Bin encoding & polarity** | Confirmed at `0x604c0b58` & `0x60675404` | Unsigned 8-bit, **inverted** (`255` = floor/blank; smaller value = stronger signal). Built-in 800-byte test/demo waveform at `0x60675404` spans `97..225` with peaks dipping downward |

### 1.2 AF-FFT / Oscilloscope & Audio Ingest (`RSPI4` DMA)

- `RSPI4` (`0xE800E804`) ping-pong DMAs **`0x2260` (8,800 bytes)** between `0x603AB800` and `0x603ADA60` (callback `0x604450c8`).
- Bytes `0..799` (800 bytes) feed the AF-FFT / oscilloscope processor (`0x60423224`); processed 600-byte trace is returned by `0x604232c8` (`[0x6092478c + 0xC24]`).
- Bytes `800..8799` (8,000 bytes) feed the 16-slot PCM SD-card audio recorder ring (`0x60939F00`, `0x60407978`) and `audio_codec` playback (`0x604088c8`).

### 1.3 Built-in Stock Scope Export (`RSPI0` — `spi_slave_task`)

`spi_slave_task` (`0x60410304`, priority 5) runs continuously on stock DISPLAY V01.10 and prepares a **4,096-byte** MISO DMA frame at **`0x603AA800`** → `RSPI0.SPDR` (`0xE800C804`), refreshed every 4 ticks (`0x60410408–0x60410424`):

| Offset in 4,096 B MISO Frame | Length | Source | Content |
|---|---:|---|---|
| `0x000–0x351` (`0x603AA800`) | 850 B (`0x352`) | `0x604101a4` → `0x60461548` (`0x60970A9F`) | **Live RF band scope bins** |
| `0x6A4–0x8FB` (`0x603AAEA4`) | 600 B (`0x258`) | `0x60410188` → `0x604232c8` | **Live AF-FFT / oscilloscope bins** |
| `0xB64–0xC9D` (`0x603AB364`) | 314 B (`0x13A`) | `0x60410178` (called from `0x60442444`, `0x60443280`) | **Live radio state snapshot from MAIN** (frequencies, span, mode, meters) |
| `0xFF0–0xFFF` (`0x603AB7F0`) | 16 B (`0x10`) | `0x604101c0` ← `0x604d1054` | Trailer (`0x01ee01ff...`) |

> **Implication:** Stock DISPLAY already assembles the exact panadapter + state bundle on `RSPI0` (likely for the Optima/SPA-1 docking connector or future SCU-LAN accessory). Checking continuity from RZ/A1H `RSPI0` pins to the Field's rear SPA-1 dock connector could yield a completely firmware-free hardware tap.

### 1.4 DISPLAY ↔ MAIN UART (`SCIF5`)

- **Peripheral:** `SCIF5` (`0xE8009800`), initialized with config string **`"345600 B8 PN S2"`** (`0x60415824`) → **345,600 bps, 8N2** (**31.4 kB/s** raw full-duplex).
- **Packet framing (`0x6041464c` → `0x604c1a1c` → `0x604c19e0`):**
  - Internal μITRON mailbox packet header is `[0xAA, 0x00] [len16_le = payload_len + 1]` (stripped before `SCIF5` TX at `0x604c19e0`).
  - **Actual wire format on `SCIF5` ↔ `SCI1`:** `[opcode, data..., sum8(opcode + data) & 0xFF]`.
  - TX pool (`0x604C1934`) has **32 mutex-protected slots × 1,032 B** (8 B header + **1,024 B payload**); `SCIF5` software TX ring (`0x608C0AC4`) is **4,096 B**.
- **Fire-and-forget fast path (`0x60414690–0x6041476c`) & Direct Non-Blocking `snd_mbx` (`0x6047A5E8`):**
  - Normally, `0x6041464c` enforces single-flight command/ACK/retry semantics (setting `[r5+5] = 1` and copying to retry buffer `0x60414cd8`), and both `0x604C1934` (`tloc_mtx(-1)`) and `0x604C1A1C` (`dly_tsk(1)` + `twai_sem(-1)`) can block indefinitely.
  - Our hardened DISPLAY patch leaves stock `0x6041464c` (`0x60414694`) **100% unmodified** and instead uses μITRON's non-blocking `TMO_POL = 0` primitives (`0x6047BE8C` `twai_sem(sem, 0)`, `0x6047B160` `tloc_mtx(mtx, 0)`, `0x604CF570` `pool_next_idx`, `0x6047A5E8` `snd_mbx`), dropping cleanly on contention with zero blocking in `spi_slave_task`.
- **Code cave in DISPLAY:** `spi_slave_task`'s dead `testmode` routine (`0x604104f8–0x60410730`) provides **568 bytes of guaranteed-unused ARM `.text`** (verified 0 external `B`/`BL` or literal references).

---

## 2. MAIN CPU (Renesas RX65N) — UART Map, CAT Engine & Code Cave

`PCLKB = 60 MHz` (verified against all `SCI` `SMR`/`SEMR`/`BRR` registers).

### 2.1 Complete MAIN `SCI` (UART) Map

| Channel | Base | Init Addr | Stock Baud (`SMR`/`SEMR`/`BRR`) | Role |
|---|---|---|---|---|
| **`SCI0`** | `0x0008A000` | `0xFFEA1FB0` | Dynamic via **`0xFFE80074`** (4800–115200) | **CAT-1 (USB-C Enhanced, CP2105)**; buffer `0x00008602` (`0x414` = **1,044 B**) |
| **`SCI1`** | `0x0008A020` | `0xFFEA22F8` | **345,600 bps** (`SMR=0, SEMR=0x10, BRR=10`) | **DISPLAY ↔ MAIN link**; 4-slot × **1,029 B** (`0x405`) RX ring at `0x00008A17` (516 B RX chunk) |
| `SCI3` | `0x0008A060` | `0xFFEA3B1D` | Dynamic (4800 default) | **CAT-3 (TUN/LIN jack)** |
| `SCI2,4,5,7` | `0x08A040/80/A0/E0` | `0xFFEA295A..3470` | 115,200 bps (`SEMR=0x50, BRR=64`) | Internal links (IFDSP, SDR, SPA-1, FC-80/options) |
| `SCI6` | `0x0008A0C0` | `0xFFEA377C` | Simple I²C/SPI (`SIMR`) | Internal control bus |
| `SCI9` | `0x0008A120` | `0xFFF28000` | Sync / high-speed (`BRR=0`) | Internal bus |

### 2.2 CAT-1 Baud Rate Table (`0xFFE80074`) & Turbo Option

`0xFFEA6B8E` indexes `0xFFE80074` by the CAT-1 baud setting (`0..4`; clamped at `5` by `CMP #5, R1` at `0xFFEA6B82`):

| Index | `[bgdm, abcs, cks, brr]` | Actual Baud @ 60 MHz | Notes |
|---:|---|---:|---|
| 0 | `[0, 1, 1, 194]` | 4,808 bps | Stock 4800 |
| 1 | `[0, 0, 0, 194]` | 9,615 bps | Stock 9600 |
| 2 | `[0, 1, 0, 194]` | 19,231 bps | Stock 19200 |
| 3 | `[1, 1, 0, 194]` | 38,462 bps | Stock 38400 |
| 4 | `[1, 1, 0,  64]` | 115,385 bps | Stock 115200 (**11.5 kB/s**) |
| 5 (unused) | `[0, 0, 0, 0]` | — | Available slot! `[1, 1, 0, 32]` = **227.3k (~230,400)**; with `SEMR.BRME=1` + `MDDR`, **460,800** (<0.1% err) or **921,600** — supported by CP2105 Enhanced port |

### 2.3 Key Hook Points & Free Flash in MAIN

- **CAT Dispatcher:**
  - Primary 106-name table `0xFFE80288`, 16-bit jump table **`0xFFE9CEEC`** (offsets from `0xFFEA9C77`).
  - Secondary table `0xFFE8035C` (`SP EO FD KT PE ZZ VE JP`), dispatched at `0xFFEA9A91` (with `SP` special-cased at `0xFFEA93E0` → `0xFFEA95A5`).
  - CAT response buffer: `0x00014730..0x00014B44` (**1,044 bytes**), error flag `0x00014B44`.
- **DISPLAY → MAIN RX Handler:**
  - `SCI1` wrapper: `0xFFEA6C90–0xFFEA6D70` (ring buffer `0x00008A17`, write slot `0x00009A2B`, read slot `0x00009A2C`).
  - Packet RX / ACK check: `0xFFED586E` (buffer `0x0001ACAB`, checks `0xF0` ACK at `0xFFED5927`, calls `0xFFEF16AA`).
- **Free Code Cave in MAIN:** **`0xFFF87DC2–0xFFFFFF00` = 491,838 bytes (480.3 KB)** of empty `0xFF` flash!

---

## 3. Concrete Scope-Streaming Design (USB-C Path A)

### 3.1 Bandwidth Budget

| Link | Baud | Effective Payload | 400 bins @ 15 fps | 800 bins @ 15 fps | 800 bins @ 25 fps |
|---|---:|---:|---:|---:|---:|
| DISPLAY → MAIN (`SCIF5`↔`SCI1`) | 345,600 (8N2) | ~31.4 kB/s | 6.2 kB/s (20%) | 12.2 kB/s (39%) | 20.4 kB/s (65%) |
| MAIN → PC (`SCI0` stock) | 115,200 (8N1) | ~11.5 kB/s | **6.3 kB/s (55%)** | 12.4 kB/s (tight) | — |
| MAIN → PC (`SCI0` turbo) | 230,400 / 460,800 | 23–46 kB/s | 6.3 kB/s (14–27%) | **12.4 kB/s (27–54%)** | **20.6 kB/s (45%)** |

> **Recommendation:** Start at **stock 115,200 bps** with **400 bins (2:1 peak-hold downsample of the 800 visible pixels `0x60970AB8..0x60970DD7`) at 10–15 fps**. That uses ~4.2–6.3 kB/s over stock 115,200 CAT-1, fits inside MAIN's existing **516-byte `SCI1` RX chunk** and **1,044-byte `SCI0` TX buffer** with zero buffer resizing, and leaves ~50% of CAT-1 free for normal Propulse CAT polling. Add optional 230,400/460,800 bps turbo mode later if full 800-bin @ 25–30 fps is wanted.

### 3.2 Hardened Non-Blocking DISPLAY-Side Patch (564 / 568 B in `0x604104F8`)

1. **Stack safety (`0x604D1048`):** Bumps `spi_slave_task` `t_ctsk.stksz` from `0x100` (256 B) to `0x800` (2,048 B) from the 896 KB RTOS heap (`0x606E0000..0x607C0000`, ~778 KB free). Emulated peak stack depth in `hook_scope_tx` is 32 B (8-byte AAPCS SP-aligned across all kernel calls).
2. **State RAM (`0x606C8000`):** Lives in mapped RW normal cacheable SRAM (`0x606C3000..0x606CFFFF`, 20 KB past image end `0x606C2FBC`, 47+ KB below boot stack `0x606DC000` & TTB, 0 runtime refs), guarded by 32-bit magic `0x57463031` (`"WF01"`) at `+0x08` so cold-boot SRAM garbage always defaults cleanly to **OFF (`0`)**.
3. **Enable/rate control (`0x604C987C` → `hook_rx_f3`):**
   - Receives 3-byte `[0xF3, rate_div (0..9), sum8]` from MAIN inside `uart_rx_parse` (`0x604C9858`).
   - Always clears `*out_entry` (`[r4] = 0`) before returning `0` (partial) or `3` (consumed), validates checksum + `rate_div <= 9`, initializes `STATE_MAGIC` on first write, stores `rate_div`, and resets `div_cnt = 0`.
4. **100% Non-Blocking Downsample + Direct `snd_mbx` (`0x60410424` → `hook_scope_tx`):**
   - Calls stock `0x604101a4` first so stock `RSPI0` is completely untouched. Stock `uart_send_pkt` (`0x6041464C` / `0x60414694`) is **100% UNMODIFIED**.
   - Guards against: magic mismatch, `rate_div == 0`, SD `fwupdate` UART pause (`[0x607C07D1] != 0`), duplicate `RSPI2` DMA frame counter (`[0x607C4010 + 0x18]`), rate divider, and early-boot `[0x607C02B8 + 0x30] == 0`.
   - **Non-blocking pacing reservation, then pool slot.** The order is:
     1. Take the pacing semaphore `[0x607C02B8 + 0x20]` with `twai_sem(sem, TMO_POL=0)` (`0x6047BE8C`).
     2. Under the semaphore, check pacing countdown `[0x607C02B8 + 0x1C] == 0` and `SCIF5` TX ring `[0x608C0AC4 + 0x20] == 0`. There is no unlocked pre-check.
     3. If both are idle, reserve the window: `[0x607C02B8 + 0x1C] = 3`.
     4. Release the semaphore (`sig_sem`, `0x6047A4C8`) on every path.

     The semaphore covers only check-and-reserve, never the 400-iteration build or the send. It is a plain counting semaphore with no priority inheritance, and the priority-3 pacer task (`0x60414618`) and stock `enqueue_tx` (`0x604C1A68`) wait on it with `TMO_FEVR`.

     After that, the hook takes the pool mutex `[pool + 0x84]` with `tloc_mtx(mtx, TMO_POL=0)` (`0x6047B160`), gets a 1,032-byte slot (`0x604CF570`) and releases the mutex (`0x6047C0D0`) at once. Any contention drops the sweep with balanced locks. Nothing in the path blocks: no `twai_sem(-1)`, no `tloc_mtx(-1)`, no `dly_tsk(1)`.

     A reservation is never undone. The pacer task counts `+0x1C` down once per wake-up (`0x6041461C..0x60414624`), so a reservation that ends up sending nothing (pool busy, torn frame) costs one 3-tick pacing period.
   - **The reservation is not atomic with respect to stock `enqueue_tx` (`0x604C1A1C`).** Stock polls `+0x1C` without the semaphore (`0x604C1A2C`), sends (`0x604C1A5C`), and only then takes the semaphore and writes `+0x1C = 3` (`0x604C1A68..70`). A stock producer that passed its unlocked poll before our reservation can still send in the same pacing window. Reserving before the build shrinks this race to the stock producer's own poll-to-send gap. Two stock producers already race the same way, and closing it would mean patching stock `enqueue_tx`.
   - Builds the **403-byte dedicated `0xEF` wire frame** in the pool slot (no `memcpy`). Each bin is a 2:1 peak-hold `min(a, b)` over `0x60970AB8`. The frame is self-resyncing: every byte after `0xEF` is in `0x80..0xBF`, a range that contains no stock `SCI1` first-byte opcode (see 3.3 item 2):
     ```
     [0xEF, 0x80|seq6, 0x80|(min(a,b)>>2) x 400, 0x80|((0xEF + sum(pkt[1..401])) & 0x3F)]
     ```
     The seq field is 6-bit and wraps `0x3F -> 0x00`, so host-side gap detection must work mod 64.
   - **Seqlock on the RSPI2 frame counter `fc` (`[0x607C4010 + 0x18]`).** The hook reads `fc` before the build and again after the last source load. If they differ, the frame is discarded: no send, and `last_fc`, `div_cnt` and `seq` are not committed, so the next pass retries with the newer sweep. If they match, it commits state and then enqueues with `snd_mbx` (`0x6047A5E8`) while holding neither the semaphore nor the mutex.
     - *Residual:* two writers of the source bins do not bump `fc`: the `0xFF` clear at `0x604C0A90` (via `0x604613B8` from `0x604C5B58`) and the init at `0x604C1634`. A clear in the middle of a build can still mix floor bins with live ones, and the check byte stays valid. Their execution context and frequency are unverified.

### 3.3 Hardened MAIN-Side Patch (1,188 / 491,838 B in `0xFFF87E00`)

Patched MAIN bytes are confined to six regions: `[0xFFEA2664,0xFFEA266A)`, `[0xFFEA292B,0xFFEA292F)`, `[0xFFEA93FF,0xFFEA9408)`, `[0xFFED4D98,0xFFED4D9C)`, `[0xFFF3E52E,0xFFF3E536)` and the cave `[0xFFF87E00,0xFFF882A4)`. `ftx1_main_proto.py` checks this with `check_only_declared_changes` (`MC` and `PC`) before it writes either SFL. `0xFFE8035A` and `0xFFEA938E` are now stock.

1. **CAT command `WF;` / `WFd;` (`0xFFEA93FF` not-found hook → `main_cat_unknown`):**
   - **Dispatch.** `CAT_main_task` scans the primary table (`0xFFE80288`, 105 entries, bound `0xFFEA938E`) and then the secondary table (`0xFFE8035C`, 11 entries). It reaches `0xFFEA93FF` only when neither matches; the sole xref is `0xFFEA93DE`.
     - The 9-byte error-flag write at that address now branches to the cave. The cave compares the upper-cased `cmd[0..1]` at `14[R0]` with `"WF"`.
     - On a match it calls `wf_cmd`. Otherwise it replays the error-flag write.
     - Both paths rejoin at `0xFFEA9408`, which sends `?;` if the flag is set and then sends any staged reply.
     - Every stock command, including `DGDP;`, dispatches exactly as before. The live DG sub-command operand `'DP'` at `0xFFE8035A` (read by the matcher at `0xFFEAF9EA`) and the loop bound at `0xFFEA938E` are untouched. Lowercase `wf;` also works, because the scan upper-cases first.
   - `WF;` replies `WF<0..9>;` (default `WF0;` on cold boot via `0x57463031` magic guard in free Expansion RAM `0x0083C000`).
   - `WF0;`..`WF9;` updates `wf_rate`, clears `wf_tx_pend`, queues `[0xF3, rate, sum8]` via non-blocking `wf_f3_pend` (`+0x06`), and calls `wf_try_send_f3()` (which sends immediately if `SCI1` is idle, or defers cleanly to `CAT1_flush` without stalling the superloop or returning spurious `?;`, and drains the 3 bytes ~87 µs post-send so no stock `SCI1_send` can splice mid-`0xF3`).
   - **Baud gate (`wf_baud_ok`).** While CAT-1 (`SCI0`) runs below 37,500 bps, `WFn;` with n > 0 is refused with `?;`. `WF0;` and `WF;` always work.
     - The rate is derived from the live registers on every call: `SMR.CKS` (n), `BRR` (N), `SEMR.ABCS/BGDM/BRME` and `MDDR` (M).
     - At PCLKB = 60 MHz, B = 60e6 / D with D = (32 >> (ABCS + BGDM)) · 4ⁿ · (N + 1) · 256/M. The test is D ≤ 1600, computed as `(N + 1) << (2n + 13 − ABCS − BGDM) ≤ 1600 · M` (M = 256 unless BRME).
     - The stock CAT-1 menu gives D = 12480 / 6240 / 3120 / 1560 / 520 for 4800 / 9600 / 19200 / 38400 / 115200. So 38,400 and 115,200 pass and 19,200 and below fail.
     - Why the floor: a 416-byte WF frame is 4,160 bits on the wire (8N1).
       - At 38,400 one frame takes 108 ms, which allows about 9 fps.
       - At 19,200 it takes 217 ms, under 5 fps. Every frame would also hold off stock CAT-1 replies for that long, because `CAT1_flush` defers them until `TEI0`.
2. **Self-resyncing `0xEF` `SCI1` RX framing (`0xFFEA2664` → `main_sci1_isr_byte`, `0xFFEA292B` → `main_sci1_len_clamp`):**
   - **Why.** The stock `SCI1` first-byte switch (`0xFFEA267B..0xFFEA26F2`) knows these opcodes:
     - Fixed length: `0x06 0x15 0x65 0xC3 0xC4 0xC5 0xE0..0xE8 0xFE 0xF1 0xFD 0xF0`.
     - Length from the header: `0x4F 0x5A 0xF2`.

     The old framer trusted a fixed 403-byte length. On a gap-free stream, a single dropped byte made it swallow the first byte of the next frame. From then on it parsed bins as opcodes, which forged ACK/NAK/`0xE*` packets and overran the 0x405-byte slot (183/200 seeds overflowed in the model). None of the stock opcodes falls in `0x80..0xBF`, so every byte after `0xEF` is now kept in that range.
   - **Per-byte hook at `0xFFEA2664`** (6 B `MOV.L #0x3D220,R14`). It runs for every received byte, after the stock timer6 resync. Sole xref `0xFFEA2630`, plus fall-through. It clobbers only `R14`/`R15`, and `R15` is written before it is read on every stock path.
     - `idx != 0`, `pkt[0] == 0xEF` and the new byte is outside `0x80..0xBF`: the frame is broken. Move the byte to the slot start and set `idx = 0`, just as the stock timer6 resync does, then handle it as a first byte.
     - `idx == 0` and `pkt[0] == 0xEF`: set `[0x0003D222] = 403` and skip the switch (`BRA 0xFFEA27DC`).
     - Anything else: replay the displaced `MOV.L` and continue at `0xFFEA266A`. Stock packets never start with `0xEF`, so their handling is unchanged.
   - **Length clamp at `0xFFEA292B`** (4 B `MOV.L #0xA,R2; MOV.L #6,R1`). This is the common tail of the stock length fix-ups; the xrefs are `0xFFEA284A`, `0xFFEA28BB` and `0xFFEA28E6`, plus a fall-through. It clamps the target to the 0x405-byte slot, so a corrupted `0x4F`/`0x5A`/`0xF2` length can no longer overrun the next slot. Legitimate targets (≤ 0x405, e.g. 406-byte `0xF2` blocks) are unchanged.
   - Residual: a duplicated byte inside a frame keeps the length at 403 and every byte in range. The check byte then rejects it except for a 1/64 chance. Such a frame would show one shifted bin run.
   - Residual (resync trade-off, independent review of 2db81b4): the `0xFFEA2664` hook restarts a frame on *any* byte outside `0x80..0xBF`, not only on `0xEF`. This is what lets a stock packet that follows a frame with a dropped byte (an SCI1 overrun) survive intact. The cost: SCI1 has no parity, so a single data-bit error in a frame body can turn a bin into a stock opcode. Bit 6 maps `0x83..85`→`C3..C5`, `0xA0..A8`→`E0..E8`, `0xB0..B2`→`F0..F2`, `0xBD/BE`→`FD/FE`; bit 7 maps `0x86/0x95`→`06/15`. In a model of all 3,216 single-bit errors in one frame, 126 (3.9%) produced a spurious stock packet. In 15 of them (13 as `0xF2`) the length came from two body bytes, so the `0x292B` clamp stopped it at 0x405 B. That swallows about 2.5 following frames plus any stock packet in that window, unless a timer6 gap ends it first. Spurious packets still face the stock length check (`0xFFED5790`) and the sum8 check (`0xFFEE4544`, which sets the error bytes `0x3C8F2/3` on failure). Spurious `F2`/`5A` packets get length 0 and are dropped. Resyncing only on `0xEF` would remove this case but would lose the stock packet after an overrun instead. The design favours overruns, because ISR latency is the more likely fault on this on-board link. Repro: `/tmp/rev2db8.dphq/bitflip.py` (outside the repo).
3. **Receive `0xEF` from DISPLAY (`0xFFED4D98` → `main_sci1_rx_hook`):**
   - **ONLY intercepts dedicated opcode `0xEF` (exact length 403)** — **100% of stock `0xF2` option-fwupdate packets pass through completely untouched even while `wf_rate != 0`!**
   - Checks that every byte in `pkt[1..401]` is in `0x80..0xBF` and that `pkt[402] == 0x80 | ((0xEF + sum(pkt[1..401])) & 0x3F)`. It drops the frame while `wf_baud_ok()` is 0, which covers a baud change made after `WFn;` was accepted. It also checks `wf_rate != 0` and suppresses during TX (`[0x00017B54] != 0`) or while `SCI0` is busy (preventing any mid-TX buffer tear on slow CAT-1 baud rates), and queries live MAIN metadata: RX Hz (`0xFFEC6639(4)` → `0xFFEC67C3`, clamped `<= 999,999,999`), mode (`0xFFEC670F` translated via stock ASCII table `0xFFE80378`), and per-band scope span (`0xFFEC7BDD(hz)` clamped `< 18` → `0x00005014`/`0x00005026` selected by `[0x000050F8] == 2`).
   - **CAT-1 Wire Format (416 bytes, pure 6-bit printable ASCII / 100% lossless UTF-8):**
     ```
     WF<seq_hex2><freq_hz_9><span_hex1><mode_cat_char><400 chars in 0x3E..0x7D ('>'..'}')>;
     ```
     Each bin encodes `0x3E + ((255 - raw) >> 2)` (64 amplitude levels, zero `;` inside payload, 100% lossless across UTF-8/Node/TS/Rust serial stacks). MAIN computes it from the wire byte `w = 0x80 | (raw >> 2)` as `0xFD - w`, which gives the same bytes as before. `seq_hex2` is now `00..3F` (6-bit, wraps mod 64).
   - Staged in a **dedicated 416-byte buffer (`0x0083C020`)** completely isolated from stock CAT-1 buffer `0x000328CE`.
4. **Serialized `CAT1_flush` Arbitration (`0xFFF3E52E` → `main_cat1_flush_hook`):**
   - Flushes any deferred `wf_f3_pend` on `SCI1`.
   - Checks full `SCI0` hardware idle (`[0x0003D218] == 0`, `(SCI0.SSR & 0x04) != 0`, `(SCI0.SCR & 0xA4) == 0`).
   - **Strict stock CAT reply priority:** checks `[0x0003F4B0] != 0` *first* (note stock `cat_stage_reply` `0xFFF3DB90` pre-sets `[0x00008A16] = 1` before `CAT1_flush` runs) and executes the stock flush path.
   - **Anti-starvation (`0xFFF3DB31`):** before launching a `WF` frame, peeks the shared CAT RX FIFO (`0x0082B658`) head port; if a CAT-1 command (`port == 2`, e.g. `WF0;` or `FA;`) is waiting, yields immediately so `CAT_main_task` (`0xFFEA92B5`) processes it on that same tick (zero `WF0;` live-lock and zero CAT-2/CAT-3 head-of-line blocking).
   - Sets `[0x00008A16] = 1` (`0xFFEA6C6C`) before calling `SCI0_send(0x0083C020, 416)` (`0xFFEA6C85`, rolling back via `0xFFEA6C62` on unexpected busy), so stock `cat_is_tx_busy(2)` (`0xFFF3DBEC`) automatically defers new CAT replies until `TEI0` (`0xFFEA2284`) finishes byte 416.
   - **CAT-1 baud rate:** `>= 38,400` bps is enforced by `wf_baud_ok` (item 1). `115,200` bps is strongly recommended: 36 ms/frame vs 108 ms @ 38.4k.
   - **Monotonic S-record emission:** `patch_main_srec` emits 16-byte aligned `S3` cave records in strictly ascending address order before `0xFFFFFF00`, verified compatible with Yaesu's actual RX65N S-record flasher (`0x6040AA84..0x6040C700`). It raises if the cave overlaps a stock record, or if any patched byte outside the cave is not covered by a stock record.

---

## 4. Safety, Brick Risk & Next Steps

### Risk Profile
- **MAIN (Renesas RX65N):** Low risk — MAIN has standard SD-card update + recovery, and our patch only touches a tiny hook + empty flash at `0xFFF87DC2+`.
- **DISPLAY (Renesas RZ/A1H):** **High risk until tested in an emulator**, because no verified user recovery exists for a bad DISPLAY flash (though `FTX-1_DISPBOOT_V` at `0x6040a408` proves a separate bootloader image exists — we should verify whether boot-key recovery invokes `DISPBOOT` cleanly before flashing real hardware).

### Recommended Execution Order
1. **Check Path B (`RSPI0`) first (zero risk):** Check FTX-1 Field rear SPA-1 dock pinout / schematics / FCC internal photos to see if RZ/A1H `RSPI0` is exposed externally. If yes, we can stream stock 850-bin RF + 600-bin AF scope with **zero firmware modifications**.
2. **Coordinate with WG3U / SQ9PD with concrete specs:** You now have exact addresses (`0x60970A9F`, `0x6041464c`, `0x604104f8`, `0xFFED586E`, `0xFFE80074`, `0xFFF87DC2`) — far beyond a high-level wish list. Share the `0xEF`/`0xF3` DISPLAY↔MAIN protocol + `WF...;` CAT frame spec so WG3U can test the ~120-byte DISPLAY patch in their emulator immediately.
3. **Stand up a local RZ/A1H Unicorn/QEMU smoke-test harness** (using `display_v0110.bin` at `0x60400000`) to verify the DISPLAY patch in emulation ourselves if WG3U cannot share their emulator.
4. **Build the MAIN V01.13 patch + Propulse bridge adapter** (`WF...;` frame parser → existing panadapter WebSocket stream).

---

## 5. Community Ecosystem & Recovery Update (2026-12-01)

- **BI7KGD (`iCassius` / `@CassiusHwang`, HamCQ thread `9551`):**
  - *v1.7 release:* Modifies `DISPLAY V01.10` + `MAIN V01.13` `.SFL` directly (Simplified Chinese menus, mic P1–P4, SQ9PD bottom bar + SWR scan, BD8DIN CW/FT8, APRS PATH1–4, 98–99 MHz RX fix by BD7PPA, ATAS CAT fix) and flashes via Yaesu's native SD bootloader **`[QMB] + [V/M] + [M►V] + Power`**.
  - *Nov 29, 2026 YouTube preview ("Yaesu FTX-1 Custom Application Platform Firmware"):* Under development — a **one-time base DISPLAY firmware mod that dynamically loads custom app code from the SD card into RZ/A1H's 10 MB RAM at runtime** (no re-flashing internal QSPI flash per iteration). BI7KGD also commented (Nov 30) that he is opening a coordination issue on `sq9pd/Yaesu-FTX-1-mod`.
- **BD8DIN (`SernRounder/ftx1_rev`):** FTX-1 reverse-engineering notes, memory maps, and CW/FT8 decoding hooks.
- **Related CAT utilities:** `bg7nzl/ftx1ctl` (Python GUI + audio waterfall + rigctl server) and `byf3332/Yaesu-FTX1-Cat-Tunnel`. None of the community tools yet stream wideband RF scope bins over CAT.
- **`DISPBOOT` & A/B Flash Slot Disassembly (`0x604ca7d4–0x604caa0c`):**
  - Confirmed in `DISPLAY V01.10`: `DISPBOOT` occupies `0x00000000` in QSPI flash, completely separate from the A/B `DISPLAY` application slots (metadata sectors at `0x3E0000`/`0x3F0000`). Normal `DISPLAY` updates never overwrite `DISPBOOT`.
  - Power loss mid-flash is safe, **but** after CRC verification `0x604caa0c` erases the previous slot's 20-byte boot metadata header — so a crashing `DISPLAY` image boot-loops unless `[QMB] + [V/M] + [M►V] + Power` forces `DISPBOOT` SD recovery.
  - **Verified on owner's FTX-1 Field (2026-12-01):** Powering on while holding `[QMB] + [V/M] + [M►V]` brings up the bootloader screen cleanly on the owner's radio!
- **Desk-verified Path-A Dual-CPU Prototypes (hardened across 4 adversarial red-team review cycles):**
  - [`tools/sfl_tool.py`](../tools/sfl_tool.py) — clean-room SFL decode/encode/verify with **strict typed `MC`/`PC` payload validation** (full S0/S3/S7 checksum + 1..16 B + RX65N flash bounds + monotonic non-overlapping check for `MC`; ARMv7-A exception vector table + reset target + boot SP + product marker check for `PC`; `python3 -O`-safe).
  - [`tools/ftx1_scope_proto.py`](../tools/ftx1_scope_proto.py) — 564-byte assembled ARMv7-A DISPLAY V01.10 patch (`0x604104F8..0x6041072C`) + 10 passing instruction-level emulation tests. They cover:
    - the non-blocking `TMO_POL=0` pacing semaphore, held only for check-and-reserve;
    - the pool mutex and direct `snd_mbx`;
    - the seqlock discard of torn frames;
    - the self-resyncing 403-byte `0xEF` frame, including all-min, all-max, every-value and seq-wrap encodings;
    - stock `uart_send_pkt` left untouched;
    - `0xA5`-poisoned cold-boot SRAM;
    - 32/2048 B stack depth.

    Declared `PC` regions: `[0x60410424,0x60410428)`, `[0x604104F8,0x6041072C)`, `[0x604C987C,0x604C9880)`, `[0x604D1048,0x604D104C)`.
  - [`tools/ftx1_main_proto.py`](../tools/ftx1_main_proto.py) — 1,188-byte assembled Renesas RX65N MAIN V01.13 patch (`0xFFF87E00`, stock-audited RXv2 opcodes, 0 bad S-record checksums, 100% monotonic 16-byte `S3` order) + a 10-step **dual-CPU ARMv7-A DISPLAY ↔ RX65N MAIN loopback test**. The steps cover:
    - CAT dispatch parity, stock vs patched, over 738 commands plus the `DGDP` matcher;
    - the `WF` baud gate at 4,800 and 38,400 bps, plus the RX-hook baud drop;
    - the real patched `SCI1` RX ISR (`0xFFEA2531`) fed frames cut at bytes 1/2/200/401/402, a stray `0xEF`, the length clamp, `0xF2`/0x405 parity, and every first byte × gap;
    - untouched `0xF2` block-`0x57` passthrough while `wf_rate==2`;
    - real stock `CAT1_flush` preemption and the CAT-1 anti-starvation yield (`0xFFF3DB31`);
    - non-blocking `SCI1` `0xF3` deferral and post-send drain;
    - mid-TX buffer-tear protection.
  - [`tools/ftx1_wf_monitor.py`](../tools/ftx1_wf_monitor.py) — a zero-dependency POSIX `termios`/`select` `WF...;` monitor with `SIGTERM`/`SIGHUP`/`finally:` `WF0;` cleanup, a DISPLAY-reboot watchdog and `--rtscts`. Its `CatStreamDemux` splits the stream on `;` and classifies each fragment by grammar; resync is always on.
    - **Port ownership:** by default the port is opened exclusively (`TIOCEXCL` + `flock`) and DTR/RTS are deasserted (`--keep-dtr-rts` opts out). `--shared` skips the lock so other programs can open the same port. A serial port is not a broadcast stream: each received byte goes to whichever program reads it first, so concurrent readers split the data (torn `WF` frames, lost CAT replies) and their commands can interleave; the monitor's exit `WF0;` also stops the stream for every reader. Nothing breaks on the radio side. To run a logging/digital-mode program alongside the monitor, point it at the radio's other USB CAT port, which never carries `WF` frames, rather than using `--shared`.
    - **WF frames.** A fragment is a WF frame only if all of these hold:
      - it is exactly 416 bytes;
      - its header matches `WF` + 2 upper-hex seq + 9 decimal digits + a span index from `SPAN_KHZ` + a mode character from the stock table `12735D4B8CAF69E00HIJ0000`;
      - all 400 bins are in `'>'..'}'`.
    - **Startup and garbage.** The first fragment after attach is dropped unless it is a complete valid frame. A valid frame at the tail of a garbage-prefixed fragment is recovered. Overlong fragments are classified on their last 512 bytes only, so the results do not depend on how the input is chunked.
    - **CAT replies.** A fragment is accepted as a CAT reply only if:
      - it has a whitelisted FTX-1 2-char prefix and is at most 128 bytes;
      - its parameters come from the numeric/status set (printable text for `MT`/`KM`/`EX`);
      - at least one parameter character can never occur in a WF body.

      That last rule rejects the `AAAA...;` and `FA...;` tails a damaged frame leaves behind. The bare `?;`/`KM;` are refused right after a malformed WF fragment.
- **Adversarial Review Summary (5 cycles including external AI red-team audits):**
  - **Cycle 1 (Silicon Red-Team + Protocol/Concurrency Reviewer):** Caught & fixed 15 bugs including `ADDR_GET_VFO_MODE` +2 offset (`0xFFEC670F`), primary CAT loop bound `0xFFEA938E` (`0x69→0x6A`; reverted to stock in cycle 5), CAT struct `+10` arg offset, `0xFFEC67C3` RX freq + `0xFFEC7BDD(hz)` band clamping, `CAT1_flush` mid-frame serialization, `0x80..0xFF` UTF-8 corruption (now pure 6-bit printable ASCII `0x3E..0x7D`), cold-boot SRAM magic guards (`0x57463031`), DISPLAY `0x603A9800` DMA collision (relocated to `0x606C8000`), `hook_rx_f3` `*out_entry` clearing, and monotonic `S3` emission.
  - **Cycle 2–3 (Silicon/ABI/Bootloader + Concurrency/Protocol + Final Spot-Audit):** Independently verified **0 embedded internal CRCs** in `display_v0110.bin` or `main_flash.bin`, verified Yaesu's real RX65N S-record flasher (`0x6040AA84..0x6040C700`), verified `0x604C1934` pool blocks = 1,032 B (629 B headroom), verified every RXv2 opcode & RAM map, and caught & fixed CAT-1 superloop starvation/live-lock (`0xFFF3DB31` yield), `cat_stage_reply` pre-set `PEND=1` deadlock, non-blocking `wf_f3_pend` + 87 µs post-send `SCI1` drain, `SCI0.SCR & 0xA4` TEI0 completion guard, `hook_rx_f3` `rate_div <= 9` + `div_cnt` reset, and `ftx1_wf_monitor.py` signal/EOF/watchdog hardening.
  - **Cycle 4 (External AI Adversarial Review — 2 HIGH, 1 MEDIUM, 1 LOW, all fixed):**
    1. *HIGH (`sfl_tool.py`):* Added strict typed `MC`/`PC` payload validation in `encode_sfl` & `verify` (rejects S-records packaged as `PC` DISPLAY, bad ARM vectors, or invalid/overlapping/`>16 B` `S3` records).
    2. *HIGH (`0xF2` fwupdate collision):* Eliminated `0xF2` completely in favor of dedicated unused opcode `0xEF` (403 B fixed); stock `0xF2` option-fwupdate packets pass through 100% untouched even while streaming is active. (The cycle-4 framer hooked the unknown-opcode default at `0xFFEA27C4` and trusted the fixed length; cycle 5 replaced it with the per-byte resync hook at `0xFFEA2664`.)
    3. *MEDIUM (DISPLAY prio-5 blocking):* Replaced blocking `uart_send_pkt` (`0x6041464C` / `0x604C1934` / `0x604C1A1C`) with non-blocking `TMO_POL=0` `twai_sem` (`0x6047BE8C`) + `tloc_mtx` (`0x6047B160`) + `pool_next_idx` (`0x604CF570`) + `snd_mbx` (`0x6047A5E8`), leaving `0x6041464C` unmodified. (Later narrowed: the semaphore now covers only check-and-reserve of `[0x607C02B8+0x1C]=3`; see 3.2.)
    4. *LOW (`CatStreamDemux` mid-frame join):* Added mid-stream resync, an exact FTX-1 CAT 2-char prefix whitelist, and `MAX_CAT_MSG_LEN = 128`, blocking 401-byte `AAAA...;` / `FA...;` mid-frame suffixes. Resync is now always on (the `resync_first` option was removed), and fragments are classified by the reply grammar described above.
  - **Cycle 5 (audit 2026-12-01 — 1 HIGH, 1 MEDIUM, 1 LOW, all fixed):**
    1. *HIGH (`SCI1` framing could not resync):* After a dropped byte on a gap-free stream, the fixed-length `0xEF` framer swallowed the next frame's head, parsed bins as stock opcodes (forged ACK/NAK/`0xE*` packets) and overran the 0x405-byte slot. Fixed with the `0x80..0xBF` wire encoding, the per-byte resync hook at `0xFFEA2664` and the length clamp at `0xFFEA292B` (3.3 item 2).
       - Checked against a hand-transcribed model of the stock ISR (audit scratch, not in the repo): 4,227 single-drop runs. These were 200 random seeds plus every drop position for all-min, all-max and every-value bins, each with stock packets interleaved after every 0, 1 or 3 frames. Results: 0 damaged following frames, 0 foreign packets, 0 fake ACK/NAK/E packets, 0 overflows.
       - Before the fix, the earlier version of that model overflowed the slot in 183/200 seeds.
       - In-tree coverage: `ftx1_main_proto.py` step 5 drives the real patched ISR code in its emulator.
    2. *MEDIUM (`DGDP;` broken):* The old patch rewrote the primary-table entry `0xFFE8035A` (`'DP'→'WF'`) and its loop bound, but `'DP'` there is the live operand of the `DG` sub-command matcher (`0xFFEAF9EA`). That broke `DGDP;`. Both bytes are back to stock, and `WF` is now matched on the not-found path at `0xFFEA93FF` (3.3 item 1).
    3. *LOW (slow CAT-1):* `WFn;` (n > 0) is refused with `?;` below 37,500 bps, derived from live `SCI0` registers. The RX hook also drops frames while the rate is too low (3.3 item 1).
    - *Packaging:* validation paths raise instead of `assert`, so they still run under `python3 -O`. `patch_main_srec` raises on uncovered bytes, and both protos call `check_only_declared_changes` before writing an SFL.

---

## 6. Live Hardware Verification (Real FTX-1 Field, 2026-12-01)

Flashed and verified end-to-end on real silicon (**Yaesu FTX-1 Field**, upgraded from stock `MAIN 01-12 / DISPLAY 01-09` → stock `MAIN 01-13 / DISPLAY 01-10` → patched `MAIN V01.13` + `DISPLAY V01.10` from commit `8f7132a`).

### 6.1 Flasher & Boot Verification
- **Larger MAIN image accepted by Yaesu's real flasher:** Patched `FTX-1_MAIN_V0113.SFL` (`3,247,282 B`, +3,576 B vs stock `3,243,706 B`, CRC `0x11112377`) and patched `FTX-1_DISPLAY_V0110.SFL` (`2,896,380 B`, CRC `0xE3FDC6DA`) flashed cleanly via SD card (`/FTX-1/`, FAT32 ≤32 GB SDHC; strip macOS `._*` AppleDouble files before ejecting) and booted with zero errors.
- Live CAT confirmed `ID0840;VE00113;VE10110;FA007074000;WF0;`.

### 6.2 Actual Hardware UART-to-Port Mapping (`SCI0` = `CAT-2`!)
Static disassembly of `EX030105`/`EX030108`/`EX030110` (`0xFFF12989` / `0xFFF129CE` / `0xFFF129F8`) combined with live two-port USB-C testing proved the exact MCU UART assignment:

| FTX-1 Port | macOS USB-C Device | RX65N UART | Menu (`EX`) | Config Byte | Role |
|---|---|---|---|---|---|
| **CAT-1** (USB-C Enhanced) | `/dev/cu.usbserial-01D1389A0` | **`SCI3`** (`0x0008A060`) | `EX030105` | `0x1451+0x367F` | Normal CAT control (`38400` bps); never emits `WF` frames |
| **CAT-2** (USB-C Standard) | `/dev/cu.usbserial-01D1389A1` | **`SCI0`** (`0x0008A000`) | `EX030108` | `0x1451+0x3682` | **Dedicated `WF...;` wideband waterfall stream (`115200` bps)** |
| **CAT-3** (Rear TUN/LIN) | — | **`SCI2`** (`0x0008A040`) | `EX030110` | `0x1451+0x3684` | External tuner / linear port |

- **Note on earlier section labels:** Where Sections 1–5 and code comments refer to `SCI0` (`0x0008A000`) as "CAT-1", the physical port on the FTX-1 Field is **`CAT-2` (USB-C Standard, `EX030108`)**.
- **Architectural win:** Streaming `WF...;` on `CAT-2` (`SCI0`) at `115,200` bps leaves `CAT-1` (`SCI3`) 100% dedicated to Propulse/Hamlib/WSJT-X CAT control over the exact same USB-C cable with zero interleaving.
- **Baud change behavior:** Changing `EX030108` via CAT saves the value for the next power cycle; changing **FUNC → OPERATION SETTING → GENERAL → CAT-2 RATE** on the radio touchscreen re-clocks `SCI0` immediately (`0xFFF129CE` → `0xFFEA6B64`).

### 6.3 Live Streaming Benchmarks & RF Data Observations
- **Baud safety gate verified live:** While `CAT-2` was at factory default `4800` bps, `WF1;` and `WF2;` returned `?;` while `WF0;` and `WF;` succeeded.
- **`WF2;` @ `115,200` bps on `CAT-2` (`3.03 s` capture):**
  - **12.22 FPS** (`37` frames, `15,436` raw bytes), **`0` sequence gaps (`0x00..0x24`), `0` malformed frames, `0` garbage bytes**.
  - Decoded header matched stock CAT (`FA007074000;MD01;SS0550000;`) to the exact Hz, mode, and span (`7.074000 MHz | LSB | span=50 kHz`).
  - Simultaneous `FA;SM0;ID;` polling on `CAT-1` (`38400` bps) returned 9/9 chunks cleanly.
- **`WF1;` (full rate) @ `115,200` bps on `CAT-2` (`2.51 s` capture):**
  - **23.94 FPS** (`60` frames, ~99.6 kbps sustained), **`0` malformed frames, `0` garbage bytes**, 2 graceful non-blocking backpressure skips across 62 sweeps (6-bit `seq` wrapped cleanly `0x3F → 0x00`).
- **Clean teardown:** `WF0;` immediately halted streaming and replied `WF0;` on query.
- **Edge border pixels in live RF frames:** `bins[0]` and `bins[398..399]` read `63` (the 1–2 px left/right scope border in Yaesu's 800-px sweep buffer). The 397 interior bins `bins[1..397]` carry the live RF spectrum (`min=8`, `median=14`, `max=28` on 40m during capture). Bridge consumers should trim `bins[1..397]` before auto-scaling/rendering — see [`PROTOCOL.md`](../PROTOCOL.md).
