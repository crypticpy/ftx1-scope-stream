# FTX-1 MAIN firmware: CAT command dispatch, static analysis (2026-11-30)

Read-only static analysis of the stock **MAIN V01.13** firmware
(`FTX-1_MAIN_V0113.SFL`, decoded to Motorola S-records, Renesas RX family,
code mapped `0xFFE80000–0xFFFFFFFF`). No radio, no serial ports, no network were
used. Decoded working binaries live only under `~/scratch/ftx1-fw/`; nothing
decoded or keyed is reproduced here (addresses and short opcode excerpts only).

Goal: give the propulse bridge the full set of 2-letter codes the stock firmware
accepts (documented + undocumented), the filter/width calibration it uses, and a
read on the open bench questions.

**Tooling note / limitation.** No RX disassembler is installed (Apple
`llvm-objdump` and Python `capstone` have no RX backend; no rizin/radare2/Ghidra
present, and none may be installed globally). So this is a *data-structure*
analysis: the command tables, calibration tables, and the dispatcher's
table-base loads are read directly from the image and are high-confidence.
Per-command handler *body* disassembly (exact set/read field widths, exact TX
gating) was **not** possible and is marked inferred where claimed.

---

## 1. The CAT command dispatch tables

The parser's command-name list is a packed array of 2-char ASCII codes. The
dispatcher routine at **`0xFFEA9368`** loads the table base, and the image
contains two sequential name tables scanned one after the other:

| Table | Base address | Count | Evidence (confidence) |
|---|---|---|---|
| Primary | `0xFFE80288` | **106** | `MOV.L #0xFFE80288,R2` at `0xFFEA9368`; the loop's end pointer `0xFFE8035C` is also embedded (`MOV.L #0xFFE8035C,R2` at `0xFFEA93B3`), and `(0x35C-0x288)/2 = 106`. **Confirmed.** |
| Secondary | `0xFFE8035C` | **8** | Second near-identical scan loop loads `0xFFE8035C` as its base with an inline count (`#8`). The 8 clean codes end exactly where a separate data string begins (`0xFFE80378`, referenced from 5 unrelated call sites). **Confirmed base; count high-confidence-inferred.** |

**Total accepted codes: 114** (106 + 8).

> The bytes immediately after the secondary table — `A0 A1 A2 RL EX SW` then the
> ASCII hex blob `12735D4B8CAF69E0…` at `0xFFE80378` — are **not** command
> entries. `A0/A1/A2` have a digit as the second char, `RL`/`EX` duplicate real
> entries, and `0xFFE80378` is loaded as a data string by 5 other routines.

### Full accepted list

Primary (106): `AB AC AG AI AM AO AS AV BA BC BD BI BM BP BS BU BY CF CH CN CO CS
CT DA DG DN DT ED EK EM EN EU EX FA FB FN FR FS FT GT GP ID IF IS KM KP KR KS KY
LK LM MA MB MC MD MG ML MR MS MT MW MX MZ NA NL OI OS PA PB PC PL PR PS QI QR QS
RA RC RD RG RI RL RM RS RT RU SC SD SF SH SM SQ SS ST SV TS TX UP VD VG VM VS VX
XT ZI DP`

Secondary (8): `SP EO FD KT PE ZZ VE JP`

### Diff against the CAT manual (`CAT-INVENTORY.md`)

- **Every one of the 90 documented commands is implemented** — the documented
  set is a strict subset of the firmware table (no documented code is missing).
- **24 codes are in the firmware but not in the CAT manual's command list:**

  `AS AV BY DG ED EK EM EN EU FS QS RC RD RS RT RU XT DP SP FD KT PE ZZ JP`

### Undocumented codes — meaning and transmit-safety flag

Handler bodies were not disassembled, so **function is inferred** (from Kenwood/
Yaesu CAT lineage and the bench) unless marked bench-confirmed. For transmit
safety I apply a strict posture: a code is flagged **KEYS?** (do not send) unless
static evidence or the bench shows it is read-only.

| Code | Best inference | Conf. | TX flag |
|---|---|---|---|
| `FD` | MAIN dial frequency, pushed on every dial step; frequency only | **Confirmed (bench)** | Safe — read/push only |
| `RC` | Clarifier/RIT clear (Kenwood `RC`) | Low-med | Likely safe (RX tuning) — **do not send unconfirmed** |
| `RD` | RIT down (Kenwood `RD`) | Low-med | Likely safe (RX tuning) — do not send unconfirmed |
| `RU` | RIT up (Kenwood `RU`) | Low-med | Likely safe (RX tuning) — do not send unconfirmed |
| `RT` | RIT on/off (Kenwood `RT`) | Low-med | Likely safe — do not send unconfirmed |
| `XT` | XIT on/off (Kenwood `XT`) | Low-med | Likely safe — do not send unconfirmed |
| `BY` | Busy / squelch-open status read (Kenwood `BY`) | Low-med | Likely safe (RX status) — do not send unconfirmed |
| `ZZ` | Extended-command prefix in the Kenwood TS-2000 lineage — a gateway that can reach *any* subsystem | Low | **KEYS? — highest caution; never send** |
| `AS AV DG ED EK EM EN EU FS QS RS DP SP KT PE JP` | Unknown from static analysis. `ED/EK/EM/EN/EU` form a contiguous "E-group" cluster (plausibly extended menu/EEPROM/diagnostic). `SP`/`DP` sit in the secondary table | None | **KEYS? — treat as unknown; never send** |

None of the 24 names match a transmit/PTT/MOX mnemonic, and none could be
*confirmed* to key. But because handlers were not disassembled, **the bridge
keying table should keep all 24 off the send path.** The documented keying set is
unchanged and still the authority: `AC`(tune start) `BI` `EX`(writes) `KY`
`LM`/`PB`(play) `MX` `TX` `VX` `ZI` plus the state writes.

Bench-safe follow-up: the 24 can be *read*-probed (append `;`) on the real radio
with the keying lines held low, **except `ZZ`** (prefix gateway — leave it for
last and only with a parameter you understand). This is the only way to pin their
read formats without an RX disassembler.

---

## 2. Scope / waterfall / spectrum / S-meter-in-dB read command?

**No.** Confirmed two ways:

- The 114-entry table contains no code that returns spectrum/waterfall bins or a
  noise-floor value. `SS` (scope settings) is present but, consistent with the
  manual, is a *setter*; there is no paired block-read command.
- No command returns an S-meter in dB. `SM`/`RM` return the raw 0–255 meter
  value only (see §3).

The two secondary-table unknowns `SP` and `DP` are the only codes whose names
*could* hint at "spectrum"/"display", but there is no evidence they stream bins,
and the fixed short-frame CAT design makes a hidden high-rate stream unlikely.
Confidence that stock CAT has no scope read: **high.** (A read-only bench probe
of `SP;`/`DP;` would settle it definitively.) This matches the prior conclusion
that a software panadapter needs either new firmware or the USB receive-audio
path — there is no scope/I-Q over stock CAT or USB.

---

## 3. S-meter: 0–255 scale → S-units / dB

- No CAT command exposes dB; `SM`/`RM` are raw 0–255 (bench: `SM0128`,
  `RM1128000`).
- A **clean, simple 0–255→S-unit threshold table could not be isolated in MAIN**
  by static analysis. The S-unit segmentation is most likely applied on the
  DISPLAY CPU (bar rendering), not in MAIN.
- **Candidate meter-scaling curves in MAIN** (low–medium confidence, offered as
  leads, not confirmed S-unit tables):
  - `0xFFE8DF99` and `0xFFE8DFA5` — two parallel 12-point byte curves spanning
    `0 … 255` (`0,23,23,77,78,120,127,173,177,223,232,255` and a near-twin). Shape
    fits a meter breakpoint/gamma curve (possibly MAIN vs SUB, or S-meter vs a
    second meter).
  - `0xFFE94AF5`–`0xFFE94B58` — two parallel ~53-entry ramps, one a `0…52` index,
    the other signed (`≈ -107 … +52`): an interpolation table (input step →
    signed output, plausibly a dB-like meter calibration).
  - `0xFFE94958`–`0xFFE94A32` — an ascending ~106-point curve (`19 … 492`),
    another interpolation/calibration candidate.

**Recommendation:** keep the bridge's existing **bench-derived** S-meter
calibration as the source of truth; these addresses are starting points if the
curves are later confirmed with a disassembler or a controlled bench signal
sweep.

---

## 4. SH filter-width tables (index → Hz) — CONFIRMED

Two per-mode width tables are present and decode cleanly as little-endian 16-bit
Hz values:

**SSB / AM — `0xFFE94BC8`, 23 entries (SH index 1…23):**

| idx | Hz | idx | Hz | idx | Hz |
|--|--|--|--|--|--|
| 1 | 300 | 9 | 1800 | 17 | 2700 |
| 2 | 400 | 10 | 1950 | 18 | 2800 |
| 3 | 600 | 11 | 2100 | 19 | **2900** |
| 4 | 850 | 12 | 2250 | 20 | 3000 |
| 5 | 1100 | 13 | 2400 | 21 | 3200 |
| 6 | 1200 | 14 | 2450 | 22 | 3500 |
| 7 | 1500 | 15 | 2500 | 23 | 4000 |
| 8 | 1650 | 16 | 2600 | | |

**CW / RTTY / DATA — `0xFFE94BF6`, 21 entries (SH index 1…21):**
`50, 100, 150, 200, 250, 300, 350, 400, 450, 500, 600, 800, 1200, 1400, 1700,
2000, 2400, 3000, 3200, 3500, 4000` Hz.

**Bench cross-check (confirms the SSB table):** the read-only session returned
`SH0019;` for USB — index **19 → 2900 Hz**, exactly the stock USB default. This
pins `0xFFE94BC8` as the SSB SH table with **high confidence**. (`SH1003;` on the
SUB side → index 3; which table SUB draws from wasn't established on the bench —
SUB was in FM — so 150 Hz is only the narrow-table reading, not confirmed.)

There are also continuous WIDTH-step tables `30,50,100,…,3000` at `0xFFE94F84`
and `0xFFE94FBA` (two copies, MAIN/SUB), used for the fine WIDTH display rather
than the SH index. Confidence: medium.

These tables let the bridge publish the SH index→Hz mapping the manual omits (the
inventory's "no widths published" edge for `SH`).

---

## 5. Why `RA1` / `RI1` / `SF` answered `?;`

`?;` is the firmware's generic reject (bench: ~8 ms, unknown-command path).
Analysis is **behavioral/inferred** (handlers not disassembled), medium
confidence:

- **`RA1;` rejected, `RA0;` → `RA00`.** `RA` (attenuator) validates its side
  argument; side 1 (SUB) is rejected while side 0 (MAIN) works. Most likely the
  SUB receiver exposes no attenuator control in this firmware/config, so the
  handler returns `?` for `RA1`. (General pattern: per-side commands reject the
  side they don't implement rather than echoing a default.)
- **`RI1;` rejected, `RI0;` → `RI00000000`.** `RI` is a whole-radio one-read
  status; it accepts only the `0` form. The `1` variant isn't a valid argument,
  so it hits the reject path.
- **`SF;` rejected.** `SF` (FUNC-knob assignment) did not answer to a bare read.
  Either the handler requires a parameter/side even to read, or `SF` read is not
  implemented in V01.13. Lower confidence — worth a `SF0;`/`SF1;` read-probe on
  the bench.

In all three the reject is an **argument/side validation failure inside an
implemented handler**, not an unknown command — the codes are in the table
(§1). The practical bridge takeaway: don't assume every documented per-side
command answers for both sides on the FTX-1; probe side 0 and side 1 separately
and treat `?;` as "not available on that side," not "radio error."

---

## Confidence summary

| Claim | Confidence |
|---|---|
| 114 accepted codes; both table bases; primary count 106 | **Confirmed** (pointers embedded in dispatcher) |
| Secondary count = 8 (`SP EO FD KT PE ZZ VE JP`) | High (inline count + clean ASCII boundary) |
| All 90 documented commands implemented; 24 undocumented | **Confirmed** (table diff) |
| Undocumented code *meanings* and TX-safety | Inferred (naming/bench); `FD` confirmed; all 24 kept off send path |
| No scope/bin/noise-floor/dB read command | High |
| SSB SH table `0xFFE94BC8` (idx 19 = 2900 Hz) | **Confirmed** (bench match) |
| CW/DATA SH table `0xFFE94BF6` | High |
| S-meter 0–255→S-unit table | Not isolated; candidate curves only (low–med) |
| `RA1`/`RI1`/`SF` = in-handler argument rejection | Medium (behavioral) |

## Open items (need an RX disassembler — e.g. Ghidra RX in a non-global install)

1. Per-command handler addresses and the exact set/read field widths.
2. Positive confirmation of the TX-gating for each code (to shrink the KEYS?
   list from "all 24" to the few that actually touch PTT/MOX).
3. Confirm the S-meter calibration curve (one of the §3 candidates) against a
   controlled bench signal sweep.
