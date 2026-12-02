# ftx1-scope-stream

**Live wideband RF band-scope / waterfall streaming over the stock USB-C cable for the Yaesu FTX-1 transceiver (no hardware modifications).**

Clean-room dual-CPU firmware patch for stock **MAIN V01.13** (Renesas RX65N) + **DISPLAY V01.10** (Renesas RZ/A1H Cortex-A9), with instruction-level emulators, strict SFL packaging verification, and a zero-dependency host monitor.

### Live Demo (Real FTX-1 Field, 40m Band, 200 kHz Span Over Stock USB-C)

![Live FTX-1 Field 3D phosphor wideband spectrum in Propulse](docs/demo-3d-phosphor.png)

![Live FTX-1 Field 2D waterfall and spectrum in Propulse](docs/demo-2d-waterfall.png)

> **Live Hardware Verified (2026-12-01, Yaesu FTX-1 Field):**
> - Flashes and boots cleanly via Yaesu's native SD updater (`/FTX-1/`).
> - **`WF2;` @ `115,200` bps on `CAT-2`:** **12.22 FPS**, `0` sequence gaps, `0` malformed frames, `0` garbage bytes.
> - **`WF1;` @ `115,200` bps on `CAT-2`:** **23.94 FPS**, `0` malformed frames, `0` garbage bytes.
> - **Dedicated dual-port USB-C bonus:** `WF...;` streams out **`CAT-2` (USB-C Standard, `SCI0`, `EX030108`)** at `115,200` bps, leaving **`CAT-1` (USB-C Enhanced, `SCI3`, `EX030105`)** 100% free and untouched for normal CAT control (Propulse, WSJT-X, Hamlib, etc.) over the exact same USB-C cable!

---

## Disclaimer & Safety

- **Unofficial firmware modification** — not affiliated with or endorsed by Yaesu Musen Co., Ltd. Use entirely at your own risk.
- **No Yaesu firmware files are distributed in this repository.** You supply your own stock `FTX-1_MAIN_V0113.SFL` and `FTX-1_DISPLAY_V0110.SFL` downloaded from Yaesu and patch them locally.
- Always back up your memories/menus and keep untouched stock `MAIN V01.13` and `DISPLAY V01.10` `.SFL` files on hand to revert at any time.
- **Recovery note:** Powering on the FTX-1 while holding **`[QMB] + [V/M] + [M►V]`** enters `DISPBOOT` SD recovery (verified on FTX-1 Field).

---

## How It Works

Stock FTX-1 firmware has no CAT command to read RF band-scope bins (`SS` only configures scope settings, and `MAIN` never receives scope bins from `DISPLAY`).

This patch adds a minimal, non-blocking pipeline across the existing internal UART (`SCIF5` ↔ `SCI1` @ `345,600` bps):

1. **DISPLAY V01.10 (`tools/ftx1_scope_proto.py`, 564 B ARMv7-A cave):**
   - Hooks `spi_slave_task`, reads the live 800-pixel RF scope buffer (`0x60970AB8`) with a seqlock tear check, downsamples 800 → 400 peak-hold 6-bit bins, and sends a 403-byte self-resyncing `0xEF` packet using 100% non-blocking uITRON calls (`TMO_POL=0`) so DISPLAY→MAIN traffic can never stall.
   - Controlled by a 3-byte `0xF3` packet from MAIN (`[0xF3, rate_div, sum8]`). Cold-boot default is **OFF** (`rate_div = 0`).
2. **MAIN V01.13 (`tools/ftx1_main_proto.py`, 1,188 B RXv2 cave):**
   - Adds a self-resyncing per-byte `0xEF` framer and 1,029 B slot clamp to the `SCI1` RX ISR (leaves stock `0xF0`/`0xF1`/`0xF2` and option firmware updates untouched).
   - Adds the `WF` CAT command on the CAT not-found path (leaves primary/secondary CAT tables and `DGDP;` 100% stock):
     - `WF;` → replies `WF<0..9>;`
     - `WF0;` → stops streaming immediately
     - `WF<1..9>;` → streams every `N`-th sweep on **`CAT-2` (`SCI0`)** (refused with `?;` if `CAT-2` baud `< 37,500` bps; automatically pauses during TX and resumes on RX).
   - Formats each frame into a dedicated 416-byte pure printable ASCII (`0x3E..0x7D`, zero internal `;`) `WF...;` frame flushed on `CAT-2` (`SCI0`) with strict stock-CAT priority and anti-starvation yield.
3. **Host Monitor (`tools/ftx1_wf_monitor.py`):**
   - Zero-dependency POSIX serial monitor + hardened `CatStreamDemux` (exclusive port lock, automatic DTR/RTS deassertion so PTT/CW is never keyed, clean `WF0;` shutdown on `SIGINT`/`SIGTERM`).

---

## Quick Start

### 1. Place Stock Yaesu Firmware Files Locally
Download Yaesu's official **MAIN V01.13** and **DISPLAY V01.10** firmware archive and copy these two files into `firmware/` (gitignored):
- `firmware/FTX-1_MAIN_V0113.SFL`
- `firmware/FTX-1_DISPLAY_V0110.SFL`

### 2. Verify Stock Images & Run All Offline Emulation Tests
```bash
python3 -O tools/sfl_tool.py verify firmware/FTX-1_MAIN_V0113.SFL firmware/FTX-1_DISPLAY_V0110.SFL
python3 tools/ftx1_scope_proto.py
python3 tools/ftx1_main_proto.py
python3 tools/ftx1_wf_monitor.py --mock
```

### 3. Emit Patched `.SFL` Files for Your SD Card
```bash
python3 tools/ftx1_main_proto.py --emit patched
python3 -O tools/sfl_tool.py verify patched/FTX-1_MAIN_V0113.SFL patched/FTX-1_DISPLAY_V0110.SFL
```
Copy `patched/FTX-1_MAIN_V0113.SFL` and `patched/FTX-1_DISPLAY_V0110.SFL` into `/FTX-1/` on a FAT32 SDHC card (≤32 GB; on macOS, remove any `._FTX-1_*.SFL` AppleDouble files before ejecting!) and run the normal Yaesu SD firmware update.

### 4. Configure `CAT-2` Baud & Stream Live Waterfall
On the FTX-1 screen:
- **FUNC → OPERATION SETTING → GENERAL → CAT-2 RATE → `115200bps`**

Then open the **USB-C Standard (`CAT-2`)** port in the live terminal viewer (leave your normal CAT software on `CAT-1`!):
```bash
# macOS example (...0 is CAT-1 Enhanced, ...1 is CAT-2 Standard)
python3 tools/ftx1_wf_monitor.py /dev/cu.usbserial-01D1389A1 --baud 115200 --rate 2
```
Use `--rate 1` for ~24 FPS; press `Ctrl-C` to cleanly send `WF0;` and stop streaming.

---

## Documentation

- **[PROTOCOL.md](PROTOCOL.md)** — Exact `WF` CAT control & 416-byte wire format spec for panadapter / remote-control apps (Propulse, `ftx1-remote`, `ftx1ctl`, `cat-ftx1`, etc.), including TypeScript reference parser and edge-bin trimming.
- **[INTEGRATION-GUIDE.md](INTEGRATION-GUIDE.md)** — Compact patch footprint, declared address ranges, RAM map, cave relocation rules, and checklist written for **firmware mod maintainers and AI coding agents** (`SQ9PD`, `WG3U`, `BI7KGD`, `BD8DIN`, etc.).
- **[docs/SCOPE-PIPELINE.md](docs/SCOPE-PIPELINE.md)** — Full clean-room reverse-engineering notes, 5 adversarial audit cycles, and live silicon benchmarks.
- **[docs/CAT-FIRMWARE.md](docs/CAT-FIRMWARE.md)** — Stock MAIN V01.13 CAT command table analysis.

---

## License

MIT License — see [LICENSE](LICENSE). All code and documentation in this repository are 100% clean-room derived from stock Yaesu firmware analysis and free to integrate into any community patcher or host application.
