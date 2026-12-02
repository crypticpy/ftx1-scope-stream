# FTX-1 `WF` Wideband Waterfall Wire Protocol

**Status:** Verified live on real hardware (**Yaesu FTX-1 Field**, patched `MAIN V01.13` + `DISPLAY V01.10`, 2026-12-01).  
**Reference parser & mock test:** [`tools/ftx1_wf_monitor.py`](tools/ftx1_wf_monitor.py) (`python3 tools/ftx1_wf_monitor.py --mock`).

---

## 1. Dual-Port USB-C Topology (Hardware-Verified)

The FTX-1 exposes two FTDI USB-serial interfaces over its stock USB-C cable:

| Radio Port | macOS Device Example | RX65N UART | Menu (`EX`) | Recommended Role | Baud |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CAT-1** (USB-C Enhanced) | `/dev/cu.usbserial-01D1389A0` | `SCI3` | `EX030105` | Normal CAT control (`FA`, `MD`, `SM`, `TX`) — **never emits `WF` frames** | `38400` |
| **CAT-2** (USB-C Standard) | `/dev/cu.usbserial-01D1389A1` | `SCI0` | `EX030108` | **Dedicated wideband waterfall stream (`WF...;`)** | `115200` (min `38400`) |

- `WF;` / `WF0;` / `WF<1..9>;` commands are accepted on **any** CAT port; the 416-byte `WF...;` spectrum frames are emitted exclusively on **`CAT-2` (`SCI0`)**.
- Setting `CAT-2 RATE` via touchscreen (**FUNC → OPERATION SETTING → GENERAL → CAT-2 RATE → `115200bps`**) re-clocks `SCI0` immediately; writing `EX0301084;` over CAT saves it for the next power cycle.

---

## 2. Live Measured Benchmarks (FTX-1 Field, 40m)

| Command | `CAT-2` Baud | Measured FPS | Sequence Gaps | Malformed / Garbage | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`WF2;`** (recommended default) | `115200` | **12.22 fps** | **0 / 37** | **0 / 0** | Smooth, zero drops, plenty of headroom |
| **`WF1;`** (high-FPS mode) | `115200` | **23.94 fps** | 2 / 62 (graceful skip) | **0 / 0** | ~100 kbps sustained (near 115.2 kbps wire ceiling) |

Simultaneous `FA;SM0;ID;` queries on `CAT-1` (`38400` bps) returned 100% cleanly during both captures.

---

## 3. Control Commands

| Command | Direction | Reply | Behavior |
| :--- | :--- | :--- | :--- |
| `WF;` | Host → Radio | `WF<0..9>;` (or `?;` on stock firmware) | Query active sweep divider (`WF0;` = off). |
| `WF0;` | Host → Radio | *(none on success)* | Stop streaming immediately. Always accepted (even `< 37,500` bps). |
| `WF<1..9>;` | Host → Radio | *(none on success; `?;` if `CAT-2` < 37,500 bps)* | Stream every `N`-th display sweep (`1` ≈ 24 fps, `2` ≈ 12.2 fps, `3` ≈ 8 fps). |

- **Cold-boot default:** Always `WF0;` (OFF).
- **TX auto-pause:** Firmware automatically suppresses `WF` frames while transmitting (`RAM_TX_STATE != 0`) and resumes on RX.

---

## 4. Exact 416-Byte Frame Format (Pure Printable ASCII / Valid UTF-8)

Every waterfall frame is **exactly 416 bytes**, terminated by `;` (`0x3B`), with **zero `;` bytes anywhere in bytes `0..414`**:

```text
Offset   Len  Field       Encoding & Range
-------  ---  ----------  -----------------------------------------------------------------
0..1     2    prefix      Literal ASCII "WF" (0x57, 0x46)
2..3     2    seq         2 uppercase hex digits "00".."3F" (6-bit counter, wraps 0x3F -> 0x00)
4..12    9    freq_hz     9 zero-padded decimal ASCII digits in Hz (e.g. "007074000" = 7.074 MHz)
13       1    span_idx    1 ASCII digit "0".."9" (see span table)
14       1    mode_char   1 ASCII CAT mode char (matches stock MD0 table)
15..414  400  bins        400 bytes in 0x3E..0x7D ('>'..'}'); integer level = byte - 0x3E (0..63)
415      1    terminator  Literal ASCII ";" (0x3B)
```

### Span Table (`span_idx` → kHz)
`{ 0: 1, 1: 2, 2: 5, 3: 10, 4: 20, 5: 50, 6: 100, 7: 200, 8: 500, 9: 1000 }`

### Mode Table (`mode_char` → Mode Name)
`1`=LSB, `2`=USB, `3`=CW-U, `4`=FM, `5`=AM, `6`=RTTY-L, `7`=CW-L, `8`=DATA-L, `9`=RTTY-U, `A`=DATA-FM, `B`=FM-N, `C`=DATA-U, `D`=AM-N, `E`=PSK, `F`=DATA-FM-N, `0`=UNKNOWN *(firmware table at `0xFFE80378` can also emit `H`, `I`, `J`; accept `[0-9A-FJHI]` in validation)*.

### Validation Regex (Bytes `0..15`)
```regex
^WF([0-9A-F]{2})([0-9]{9})([0-9])([0-9A-FJHI])$
```
Verify `length === 416`, `buf[415] === 0x3B`, and every byte in `buf[15..414]` is within `[0x3E, 0x7D]`.  
Sequence gap (6-bit counter): `((currSeq - prevSeq - 1) & 0x3F)`.

---

## 5. Signal Processing & Safety Notes

1. **Trim the 3 LCD border bins:** On real hardware, `bins[0]` and `bins[398..399]` read `63` (the vertical scope border line inside the 800-px sweep buffer). Trim to **`bins.slice(1, 398)` (397 active RF bins)** before auto-scaling or plotting.
2. **Amplitude orientation:** `0` (`'>'`) = scope bottom / noise floor, `63` (`'}'`) = scope top / strongest peak (linear in LCD scope height = log in RF amplitude).
3. **Frequency axis:** `freq_hz` is MAIN VFO-A RX frequency; in CENTER mode the 397 bins span `[freq_hz - span_hz / 2, freq_hz + span_hz / 2]` left-to-right.
4. **NEVER assert DTR/RTS on open:** Explicitly set `dtr: false, rts: false` (Yaesu USB ports can map DTR/RTS to PTT/CW keying).
5. **Resync & teardown:** Discard the first `;`-terminated fragment on attach unless it is an exact valid 416-byte `WF` frame. Always send `WF0;` with a bounded timeout on disconnect/exit. If `WF;` replies `?;`, fall back cleanly to CAT-only mode.

---

## 6. Reference TypeScript Parser

```ts
const WF_FRAME_LEN = 416;
const WF_BODY_MIN = 0x3e; // '>'
const WF_BODY_MAX = 0x7d; // '}'
const WF_HDR_RE = /^WF([0-9A-F]{2})([0-9]{9})([0-9])([0-9A-FJHI])$/;
const SPAN_KHZ = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000] as const;

export interface Ftx1WfFrame {
  seq: number;        // 0..63 (wraps mod 64)
  freqHz: number;     // MAIN VFO-A Hz
  spanIdx: number;    // 0..9
  spanHz: number;     // 1_000..1_000_000
  modeChar: string;   // stock CAT MD0 code
  bins: Uint8Array;   // 397 interior RF bins (0..63), border bins [0, 398, 399] trimmed
}

export function parseWfFrame(buf: Uint8Array): Ftx1WfFrame | null {
  if (buf.length !== WF_FRAME_LEN || buf[415] !== 0x3b) return null;
  const hdr = Buffer.from(buf.subarray(0, 15)).toString("ascii");
  const m = WF_HDR_RE.exec(hdr);
  if (!m) return null;

  for (let i = 15; i < 415; i++) {
    if (buf[i] < WF_BODY_MIN || buf[i] > WF_BODY_MAX) return null;
  }

  const bins = new Uint8Array(397);
  for (let i = 0; i < 397; i++) {
    bins[i] = buf[16 + i] - WF_BODY_MIN; // trims index 0 and indices 398..399
  }

  const spanIdx = Number(m[3]);
  return {
    seq: parseInt(m[1], 16),
    freqHz: Number(m[2]),
    spanIdx,
    spanHz: SPAN_KHZ[spanIdx] * 1000,
    modeChar: m[4],
    bins,
  };
}
```
