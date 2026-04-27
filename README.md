# SCA-ASCON Project — Progress Log

## Project Goal
Mount a Side-Channel Attack (SCA) based on power consumption against a software implementation of the **ASCON** cryptographic algorithm running on an ARM Cortex-M4 processor (SAM4S).

**Hardware:**
- **ChipWhisperer Husky** — digital oscilloscope, 200 Msps
- **CW313** — interface board (red)
- **SAM4S ARM Target Board** — victim target (blue/green), Cortex-M4 @ 7.36 MHz

---

## Week 1

### Environment Setup

#### Virtual Machine
- Installed **Kali Linux** on VMware
- Cloned the project repository:
  ```bash
  git clone git@gitlab.eurecom.fr:renaud.pacalet/sca-ascon.git
  cd sca-ascon
  git switch -c SCA-Ascon-Attack
  ```

## Dataset

The power traces used in this branch are publicly available on Zenodo:

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.19814219.svg)](https://doi.org/10.5281/zenodo.19814219)

## Repository Structure

Only project-relevant files are annotated. ChipWhisperer framework files
(`firmware/`, `software/`, `jupyter/`, `openadc/`) are part of the upstream
repository and are not described here.

```
.
├── README.md
├── doc/
│   └── NIST.SP.800-232-ASCON.pdf         # ASCON specification (NIST)
├── firmware/mcu/simpleserial-ascon/
│   ├── simpleserial-ascon.c              # Full ASCON-128 firmware (encrypt command)
│   ├── simpleserial-ascon-round1-only.c  # Init-only firmware for CPA attack
│   ├── simpleserial-ascon-round1-w-linear-diff.c  # With linear diffusion output
│   ├── simpleserial-ascon-sweep1.c       # Round-level sweep firmware
│   ├── simpleserial-ascon-sweep2.c       # Sub-round sweep firmware
│   ├── test_vectors.c                    # KAT verification against NIST vectors
│   └── makefile
├── Week1/
│   └── acquire.ipynb                     # First trace acquisition (100 traces)
├── Week2/
│   ├── acquireSCA.ipynb                  # TVLA trace acquisition (8 groups × 1000)
│   └── WelchT-test.ipynb                 # Two-pass Welch T-test and leak analysis
├── Week3/
│   ├── sweep.ipynb                       # Round-level sweep TVLA
│   ├── sweep2.ipynb                      # Sub-round sweep TVLA
│   ├── cpa.ipynb                         # First CPA attempt
│   └── cpav2.ipynb                       # Improved CPA attack
├── Week4/
│   ├── acquire_traces.ipynb              # CPA trace acquisition
│   └── cpa_k0.ipynb                      # CPA on K0 with automatic synchronizer
└── Week5/
    ├── acquire_traces.ipynb              # CPA trace acquisition (linear diffusion)
    ├── cpa_k0_ld.ipynb                   # Nibble attack on s->x[4] after linear diffusion — recovers K0
    ├── cpa_k1_ld.ipynb                   # Nibble attack on s->x[1] after linear diffusion — recovers K1
    └── cpa_blind_attack.ipynb            # Full blind 128-bit key recovery (no key knowledge)
```


#### ChipWhisperer Installation
- Followed the official Linux installation guide:
  👉 https://chipwhisperer.readthedocs.io/en/latest/linux-install.html
- Installed dependencies: `libusb`, `libudev`, `arm-none-eabi-gcc`
- Installed ChipWhisperer Python package and Jupyter Notebook
- Configured udev rules for USB device access
- Added user to `chipwhisperer` and `plugdev` groups

---

### Tutorials Completed

#### Tutorial 0 — ChipWhisperer Setup Test (`0 - Introduction to Jupyter Notebooks.ipynb`)
- Verified Jupyter Notebook is working
- Verified `import chipwhisperer` works without errors
- Verified `matplotlib` plots render correctly (static and interactive)
- Verified `make` is installed and working:
  ```
  GNU Make 4.4.1 — built for aarch64-unknown-linux-gnu
  ```
- Verified `arm-none-eabi-gcc` compiler is installed and working

#### Tutorial 1 — Connecting to Hardware (`1 - Connecting to Hardware.ipynb`)
- Connected ChipWhisperer Husky to the VM via USB (VMware USB passthrough)
- Connected scope and target:
  ```python
  import chipwhisperer as cw
  scope = cw.scope()
  target = cw.target(scope, cw.targets.SimpleSerial)
  scope.default_setup()
  ```
- Built firmware for SAM4S target:
  ```bash
  cd ../firmware/mcu/simpleserial-base/
  make PLATFORM=CWHUSKY CRYPTO_TARGET=NONE
  ```
  Output: `simpleserial-base-CWHUSKY.hex` successfully generated
- Uploaded firmware to SAM4S:
  ```python
  cw.program_target(scope, cw.programmers.SAM4SProgrammer,
      "../firmware/mcu/simpleserial-base/simpleserial-base-CWHUSKY.hex")
  ```
- Tested SimpleSerial communication:
  - Sent `'p'` command (plaintext echo) → received 16 zero bytes ✅
  - Sent `'k'` command (key) → received warning `Unexpected start to command: z` (expected, command not implemented in base firmware) ✅
- Captured first power trace:
  ```python
  scope.arm()
  target.simpleserial_write('p', msg)
  ret = scope.capture()
  trace = scope.get_last_trace()
  ```
- Plotted power trace with `matplotlib` ✅


### ASCON-AEAD128 Theory Study

- Read NIST SP 800-232 (focus on ASCON-AEAD128)
- Studied the algorithm structure: 320-bit state, rate/capacity split, 4 encryption phases, permutation layers
- Built an interactive web explorer ([`ascon-explorer`](https://github.com/Antonello-DiPede/ASCON-AEAD128)) to visualise the full encryption trace step by step.

#### Pure C Implementation Of ASCON-AEAD128

We found the pure C implementations of ASCON-AEAD128 directly on the C-ASCON repository.

For our goal, we should use one of these two implementations, due to the fact our target to attack has a Cortex-M4 MCU:
- ref: reference implementation
- opt32: 32-bit speed-optimized implementation 

Above implementations are available [here](https://github.com/ascon/ascon-c/tree/main/crypto_aead/asconaead128)

### Pure C Implementation Of ASCON-AEAD128 — Firmware Setup

Created a new firmware target by starting from `simpleserial-base`:
```bash
cd firmware/mcu/
cp -r simpleserial-base/ simpleserial-ascon/
cd simpleserial-ascon/
mv simpleserial-base.c simpleserial-ascon.c
```

Copied all source files from the [`ref` implementation](https://github.com/ascon/ascon-c/tree/main/crypto_aead/asconaead128/ref) into `firmware/mcu/simpleserial-ascon/`:
```
aead.c         — encrypt/decrypt functions
api.h          — CRYPTO_KEYBYTES, CRYPTO_NPUBBYTES, CRYPTO_ABYTES defines
ascon.h        — ascon_state_t struct (5 x uint64_t)
constants.h    — IV constants, round counts, rate sizes
permutations.h — P12() and P8() inline functions
round.h        — ROUND() inline function (3 layers: const add, sbox, linear diff)
word.h         — LOADBYTES, STOREBYTES, PAD, DSEP macros
printstate.h   — debug print macros (compiled away when ASCON_PRINT_STATE not defined)
```

Also created `crypto_aead.h` manually (not present in ref). It declares crypto_aead_encrypt() and crypto_aead_decrypt().

`simpleserial-ascon.c` implements two SimpleSerial commands: `'k'` (set key) and `'p'` (encrypt). The trigger pins wrap `crypto_aead_encrypt()` so ChipWhisperer captures exactly the ASCON execution. The plaintext is also used as nonce (different every trace).

Modified `makefile`:
```makefile
TARGET = simpleserial-ascon
SRC += simpleserial-ascon.c aead.c
```

Built successfully:
```bash
make PLATFORM=CWHUSKY CRYPTO_TARGET=NONE
```

---

### Power Trace Acquisition (`Week1\acquire.ipynb`)

Wrote `acquire.ipynb` to connect to Husky, flash the firmware, send 100 encryptions (fixed key, random plaintext), and save traces to `traces_ascon.npz`.

Acquisition loop uses `cw.capture_trace()` which handles arm → send key → send plaintext → capture → read ciphertext.

**Results:** 100 traces acquired, shape `(100, 9000)` — 9000 samples at ~29.5 Msps (4× the ~7.4 MHz target clock). Saved to `traces_ascon.npz`.

#### Power Trace Example

![Power trace #0 — ASCON-AEAD128 encryption](images/power_trace0.png)

## Week 2
 
### Test Vector Verification
 
Before starting any attack, we verified that the ASCON-128a implementation produces correct output by testing it against the official KAT (Known Answer Test) vectors from `LWC_AEAD_KAT_128_128.txt`. Available [here](https://github.com/ascon/ascon-c/blob/main/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt).
 
We wrote `test_vectors.c`, a standalone C program that compiles and runs directly on the host machine (no hardware needed). It calls `crypto_aead_encrypt()` with known inputs and compares the output against expected ciphertext + tag values.
 
```bash
cd firmware/mcu/simpleserial-ascon/
gcc -o test_vectors test_vectors.c aead.c -I. -DNDEBUG
./test_vectors
```
---
 
### Init-Only Firmware for TVLA
 
Following the professor's instructions, we modified the firmware to execute **only the initialization phase** of ASCON-128a. The rationale: the secret key is directly involved only during initialization (loading into the state, P12 permutation, and key XOR-back). If the key leaks through power consumption, it will be in this phase.
 
The initialization phase consists of:
1. Load the initial state: `S = [IV, K₀, K₁, N₀, N₁]`
2. Apply the 12-round permutation: `S ← P12(S)`
3. XOR the key back: `S[3] ^= K₀`, `S[4] ^= K₁`
 
We created a new `simpleserial-ascon.c` that performs these operations directly (without calling `crypto_aead_encrypt()`), using the ASCON macros and structs from the reference headers, implementing only the initialization phase.
 
The `'p'` command now receives a 16-byte nonce (not plaintext), and the trigger captures only `P12 + key XOR`. The `'k'` command sets the key as before.
 
Updated makefile (no longer needs `aead.c`):
```makefile
TARGET = simpleserial-ascon
SRC += simpleserial-ascon.c
```

### TVLA Acquisition (`Week2/acquireSCA.ipynb`)
 
TVLA (Test Vector Leakage Assessment) is the standard methodology for detecting whether a cryptographic implementation leaks key-dependent information through power consumption, before mounting an actual attack.
 
We acquired **8 groups of 1000 traces each** with the following structure:
 
| Group | Key | Nonce | Purpose |
|-------|-----|-------|---------|
| 1 | Fixed | Random | T-test set A |
| 2 | Random | Random | T-test set B |
| 3 | Fixed | Random | Duplicate of 1 (two-pass filtering) |
| 4 | Random | Random | Duplicate of 2 (two-pass filtering) |
| 5 | Fixed | Random | Reserved for countermeasure testing |
| 6 | Random | Random | Reserved for countermeasure testing |
| 7 | Fixed | Random | Reserved countermeasure dup |
| 8 | Random | Random | Reserved countermeasure dup |
 
Groups 1 & 3 use the same fixed key but independent random nonces. Groups 5–8 are reserved for future countermeasure evaluation.
 
Scope settings:
```python
scope.adc.samples     = 12000
scope.adc.stream_mode = False   # needed on Husky to avoid FIFO conflict
```
 
Each group saved to `tvla_traces/groupN.npz` with keys: `traces`, `keys`, `nonces`.
 
#### Init-Only Power Trace
 
The single trace below shows the 12 permutation rounds of P12 clearly visible as repeated structures across ~11000 samples:
 
![Single trace — ASCON init-only](images/init_only_trace.png)
 
---
 
### Welch T-Test Leakage Assessment (`Week2/WelchT-test.ipynb`)
 
#### Theory
 
The Welch T-test determines whether the mean power consumption at each sample point differs between the fixed-key group and the random-key group. If no information leaks, the two distributions should be statistically indistinguishable.
 
For each sample position j:
 
$$t_j = \frac{m_{A,j} - m_{B,j}}{\sqrt{\dfrac{S^2_{A,j}}{n_A} + \dfrac{S^2_{B,j}}{n_B}}}$$
 
where $S^2_{A,j}$ and $S^2_{B,j}$ are the sample variances (unbiased, ddof=1).
 
**Threshold:** We reject the null hypothesis (no leakage) at sample position j if |t_j| > 4.5, corresponding to a confidence level of 99.999%.
 
#### Two-Pass Filtering
 
A single T-test may produce spurious spikes. To eliminate accidental outliers, we run two independent T-tests on independent data:
- **Pass 1:** Group 1 vs Group 2
- **Pass 2:** Group 3 vs Group 4
 
For each sample position, we keep the t-value with the smallest absolute magnitude. If a spike is genuine it survives both passes; if accidental, it appears in only one and gets eliminated.
 
#### Results
 
| | Samples exceeding ±4.5 |
|---|---|
| Pass 1 (G1 vs G2) | 1252 |
| Pass 2 (G3 vs G4) | 1306 |
| After two-pass filtering | 1099 |
 
The filtering removed ~150–200 accidental spikes while preserving the genuine leaks.
 
#### T-Test Plots
 
**Pass 1 — Group 1 vs Group 2:**
 
![T-test Pass 1](images/ttest_pass1.png)
 
**Pass 2 — Group 3 vs Group 4:**
 
![T-test Pass 2](images/ttest_pass2.png)
 
**Two-Pass Filtered Result:**
 
![T-test Filtered](images/ttest_filtered.png)

#### Leak Cluster Analysis
 
We grouped the 1099 leaking samples into contiguous clusters (merging samples within 10 positions of each other). This identified **58 leak clusters**. The top clusters by peak magnitude:
 
| Cluster | Samples | Peak t | Peak Sample |
|---------|---------|--------|-------------|
| 1 | 440–459 | +106.62 | 452 |
| 2 | 477–558 | +81.06 | 500 |
| 3 | 1268–1299 | +85.01 | 1272 |
| 4 | 1352–1419 | +82.56 | 1356 |
| 5 | 2124–2155 | +84.44 | 2128 |
| 6 | 2208–2275 | +83.21 | 2212 |
 
The full table contains 58 clusters spanning all 12 rounds.
 
#### Periodic Structure
 
The leak clusters reveal a clear periodic pattern with two dominant leaks per round, repeating every ~856 samples:
 
- **Leak A** (~32 samples wide, peak t ≈ 84): appears at samples 452, 1272, 2128, 2984, 3840, 4696, 5552, 6408, 7264, 8120, 8976, 9832, 10688
- **Leak B** (~68 samples wide, peak t ≈ 82): appears ~84 samples after each Leak A
 
The first cluster (sample 452, t = +106.62) is the strongest — it should correspond to round 1 where the key has just been loaded into the state and is not yet diffused by the permutation.
 
#### Zoomed Leak Views
 
Each zoom plot overlays the average power trace (grey area) with the t-statistic (green line), showing exactly where in the computation the leak occurs:
 
![Zoom on leak clusters](images/leak_zoom.png)
 
## Week 3



### Trigger-Low Sweep — Leak Localization

Following the professor's suggested technique, we progressively narrowed down
which part of the ASCON initialization leaks key-dependent information, changing the position of the trigger_low function.

#### Step 1 — Round-Level Sweep (`sweep.ipynb`)

We created a modified firmware (`simpleserial-ascon-sweep1.c`) where the `'r'`
command sets how many rounds (1–12) are captured between `trigger_high` and
`trigger_low`. We acquired 1000 fixed-key and 1000 random-key traces per step
and computed the Welch T-test.

| Rounds | Max t | Peak sample | Leaking samples |
|--------|-------|-------------|-----------------|
| 1      | 112.75 | 556         | 226             |
| 2      | 119.16 | 556         | 308            |
| 3      | 120.59 | 556         | 327             |
| 6      | 117.03 | 556         | 309             |
| 12     | 117.34 | 556         | 315             |


The peak is already at t≈112 with just 1 round, and the peak sample (556) does
not change when adding more rounds. This confirms the leak is in **round 1**.
The slight variation in max |t| across rows is due to statistical noise (different
set of 500 traces each time), not a real difference.

#### Step 2 — Inside Round 1 (`sweep2.ipynb`)

We created a second firmware (`simpleserial-ascon-sweep2.c`) that cuts inside
round 1, separating the S-box from the linear diffusion layer. Four capture modes:

| Mode | Captured window | Max t | Peak sample | Leaking samples |
|------|----------------|---------|-------------|-----------------|
| 0 | Setup only (no round) | 68.87 | 1064 | 77 |
| 1 | Setup + S-box only | 74.51 | 444 | 150 |
| 2 | Setup + S-box + Linear Diffusion | 113.81 | 584 | 365 |
| 3 | All 12 rounds | 80.35 | 1368 | 322 |

**Key findings:**

- The **setup phase already leaks** (t≈69): the `LOADBYTES` instructions that
  load the key into registers produce key-dependent power consumption.
- The **S-box adds little to the T-test** (t goes from 69 to 74), but it is
  the only non-linear operation — making it the target for CPA.
- The **linear diffusion produces the strongest T-test signal** (t jumps to 113)
  because its ROR and XOR operations move many bits, causing large power
  variations. However, being a linear operation, it is harder to exploit
  with CPA.
- For the attack, we should target the **S-box output of round 1**, where
  hypothetical key bytes produce distinguishable intermediate values.


### Goal

The professor asked us to:
1. Identify the exact ARM assembly instruction where the secret key and the known nonce first interact.
2. Check whether the destination register's previous value is known, to decide between Hamming Distance (HD) and Hamming Weight (HW) as the CPA leakage model.
3. Use the result to set up the Correlation Power Analysis (CPA) attack.

---

### Step 1 — Simplified firmware to isolate Round 1

The previous firmware (sweep mode 0–3) had too many code paths, which made the `.lss` assembly listing complex and hard to navigate. We created a new minimal firmware, `simpleserial-ascon-round1-only.c` that captures **exactly one thing**: the ASCON initialization state setup followed by a single call to `ROUND(&s, 0xf0)` (round 1 only: S-box + linear diffusion), with `trigger_high()` immediately before and `trigger_low()` immediately after.

A first version sent a dummy zeroed output, which caused the compiler to optimize away the `ROUND` call entirely (dead code elimination). The fix was to send the real state output `s.x[0]` and `s.x[1]` via SimpleSerial, forcing the compiler to keep `ROUND`.

The final firmware has two SimpleSerial commands only:
- `'k'` — load the 16-byte secret key
- `'p'` — receive a 16-byte nonce, run setup + Round 1, return 16 bytes of real state output

This produces a clean, minimal `.lss` with the entire ROUND logic inlined directly inside `init_round1`, with no branches, no mode switches, and no loop overhead.

---

### Step 2 — Re-acquisition and T-test with the new firmware

With the new firmware in place, we re-acquired 8 groups of traces using the same
TVLA methodology as Week 2, but adapted to the new setup:

- **1000 traces** per group
- **1000 samples** per trace
- **8 groups** (same fixed/random key structure as before)
- Saved in `Week2/tvla_traces_round1/`

We then ran the two-pass Welch T-test on groups 1–4. Results:

| Pass | Groups | Leaking samples (t > 4.5) | Peak t | Peak sample |
|------|--------|----------------------------|--------|-------------|
| Filtered (2-pass) | 1 vs 2 / 3 vs 4 | 109 | +79.68 | 408 |

The leak is confirmed and strong. The filtered T-test shows two distinct leak zones:

- **Samples 0–100:** moderate leak (t ≈ ±25 to ±55), likely the state setup phase
- **Samples 380–530:** dominant leak cluster, peak t = +79.68 at sample 408 —
  this is the S-box + linear diffusion of Round 1 where key and nonce first interact

The zoom plot on the dominant cluster (samples 404–411) shows the t-statistic spike
perfectly aligned with a sharp power transition, confirming this is a genuine
key-dependent leak and not a statistical artifact.

![Zoom on leak clusters](images/leak_zoom_round1.png)

### Step 3 — Assembly analysis

After recompiling, we analysed the new `.lss`. The compiler inlined `ROUND` entirely into `init_round1`. The ASCON state is loaded into registers as follows before `trigger_high()`:

| Register | Content | Known? |
|----------|---------|--------|
| r8 | K0_hi — bits 32–63 of K0 | No |
| r9 | K0_lo — bits 0–31 of K0 | No |
| r4 | K1_lo — bits 0–31 of K1 | No |
| r5 | K1_hi — bits 32–63 of K1 | No |
| sl | N1_lo — nonce bytes 8–11 | Yes |
| fp | N1_hi — nonce bytes 12–15 | Yes|
| r7 | N0_lo — nonce bytes 0–3 | Yes |
| r6 | N0_hi — nonce bytes 4–7 | Yes |

The IV word `ASCON_128A_IV = 0x00001000_808C0001` is a fixed constant.

---

**Quick Recap About ARM Assembly Instructions:**


| Instruction | Operation | Example |
|-------------|-----------|---------|
| `eor.w` | Bitwise XOR (32-bit): `rd = rn ^ operand2` — flips bits where mask = 1 | `eor.w r1, fp, #4096` → `r1 = fp ^ 0x1000` |
| `mvns` | Move NOT, set flags: `rd = ~operand` — flips all 32 bits | `mvns r1, r1` → `r1 = ~r1` |
| `and.w` | Bitwise AND (32-bit): `rd = rn & operand2` — keeps bits where mask = 1 | `and.w r1, r1, r8` → `r1 = r1 & r8` |
| `ldr` | Load register from memory: `rd = mem[address]` — legge una costante dalla flash | `ldr r4, [pc, #224]` → `r4 = 0x7f73fffe` |

### Step 4 — Target instructions found

Inside the inlined S-box computation, the compiler produces the following sequence to compute `t.x[4] = s->x[4] ^ (~s->x[0] & s->x[1])`, which is the first nonlinear mixing of the key and the nonce:

**Target 1 — attacks K0_hi (bits 32–63 of K0):**

```
400210:  eor.w  r1, fp, #4096     ; r1 = N1_hi ^ IV_hi  (IV_hi = 0x00001000)
400214:  mvns   r1, r1            ; r1 = ~(N1_hi ^ IV_hi)      ← fully known, varies per trace
400216:  and.w  r1, r1, r8        ; r1 = ~(IV_hi ^ N1_hi) & K0_hi   ← THE TARGET
```

**Target 2 — attacks K0_lo (bits 0–31 of K0):**

```
40020e:  ldr    r4, [pc, #224]    ; r4 = 0x7f73fffe = ~IV_lo   (IV_lo = 0x808C0001)
40021e:  eor.w  r4, sl, r4        ; r4 = N1_lo ^ ~IV_lo = ~(IV_lo ^ N1_lo)  ← fully known, varies per trace
400228:  and.w  r4, r4, r9        ; r4 = ~(IV_lo ^ N1_lo) & K0_lo   ← THE TARGET
```


Both instructions are `AND` operations where:
- One input is a **secret key slice** (r8 or r9, 32 bits of K0)
- The other input is a value **fully computable from the nonce and the fixed IV** — it changes with every trace but is always known
- The destination register's **value immediately before the write** is exactly the known nonce-derived value above

This is the ideal scenario described by the professor:

> *"An instruction that combines a register containing a portion of the key with a register containing a known nonce-derived value, and stores the result in a destination register whose previous value is also known — if we find something like this, we are almost done."*

Because the pre-write value of the destination register is known and varies per trace, we can use the **Hamming Distance model**, which is more efficient than Hamming Weight:

```
HD_target1(trace i) = HD( ~(IV_hi ^ N1_hi[i]),  ~(IV_hi ^ N1_hi[i]) & K0_hi_hyp )
HD_target2(trace i) = HD( ~(IV_lo ^ N1_lo[i]),  ~(IV_lo ^ N1_lo[i]) & K0_lo_hyp )
```

For each hypothesis on 8 bits of the key (256 hypotheses), we compute the Pearson correlation coefficient between this HD vector and the power traces at every sample point. The hypothesis that produces the highest spike at the expected sample position corresponds to the correct 8 bits of the key. Repeating this for all 4 bytes of K0_lo, all 4 bytes of K0_hi, and then K1, recovers the full 128-bit secret key.

Unfourtunately, the destination register is also the source register that stores the variable part. Let us cut down to one bit only instead of a nibble, and denote N the nonce bit and K the hypothesis on the key bit. If K=1, then for any nonce bit N, the Hamming distance between the before and after states of register r1 (for instruction at address 0x400216) is: N^(N&K) = N^N = 0. The Pearson Correlation Coefficient (PCC) is undefined. So for this reason HD is not applicable, we have also tried HW but the final results are inconsistent.

| Notebook | Description |
|---|---|
| `Week3/cpa.ipynb` | CPA attempt using HD model on AND instruction target — fails due to undefined PCC when key bit = 1 |

### New CPA Strategy: Attack on S-box Intermediate Variable

### Motivation

Following the professor's suggestion, we abandoned the search for specific
target assembly instructions and instead attacked an **intermediate variable
of the algorithm directly**, without knowing in advance which register holds
it, when, or how.

The professor suggested targeting the output of the S-box applied to the
x4 word of the ASCON state after Round 1.

---

### S-box formula for x4

The full S-box update for x4 (using XOR = +, AND = .) is:
```
x4_new = x4 + x3 + 1 + (x0 + x4) . x1
       = N1  XOR  N0  XOR  1  XOR  (IV XOR N1) AND K0
```

where the state before Round 1 is:
```
x0 = IV  = 0x00001000_808C0001   fixed constant, known
x1 = K0                          secret key bits 0..63
x3 = N0  = nonce[0..7]           known, varies per trace
x4 = N1  = nonce[8..15]          known, varies per trace
```

The professor initially suggested simplifying by removing constant terms,
obtaining:
```
intermediate = N0  XOR  N1  XOR  (N1 AND K0)
```

This simplification assumes the IV bytes are all zero, which is not the
case for ASCON-128: IV = 0x00001000_808C0001 in little-endian has bytes
`[0x01, 0x00, 0x8C, 0x80, 0x00, 0x10, 0x00, 0x00]`, several of which
are non-zero.

---

### Corrected byte-level formula

The correct formula is derived directly from the C implementation:
```c
t.x[4] = s->x[4] ^ (~s->x[0] & s->x[1])
```

where at the time of execution (after the pre-S-box XORs):
```
s->x[0] = IV ^ N1
s->x[4] = N1 ^ N0
s->x[1] = K0
```

giving:
```
t.x[4] = (N1^N0) ^ (~(IV^N1) & K0)
```

LOADBYTES is **little-endian** (verified from `word.h`:
`SETBYTE(b,i) = (uint64_t)(b) << (8*i)`, so byte[0] → bits[7:0]).

For byte position `b` (0..7) of the 64-bit word:
```
N0_b[i]  = nonce[i][b]
N1_b[i]  = nonce[i][8+b]
IV_b     = IV_BYTES[b]   where IV_BYTES = [0x01,0x00,0x8C,0x80,0x00,0x10,0x00,0x00]

intermediate_b[i] = (N0_b[i] XOR N1_b[i]) XOR (~(IV_b XOR N1_b[i]) AND K0_b_hyp)
```

Only **1 byte of K0** appears per byte position → **256 hypotheses per
byte**. K1 does not appear in the x4 formula. Repeating for all 8 bytes
of K0 recovers the full 64-bit K0.

---

### Leakage model

**Hamming Weight (HW)**:
```
Power(trace i) ≈ HW( intermediate_b[i] ) + noise
```

---

### Signal verification — known-key diagnostic

Before running the blind attack, we computed the Pearson correlation between
`HW(intermediate_b)` and the power traces using the true key and the
corrected formula. The result confirmed that a **visible correlation peak
exists** for all 8 byte positions (|r| up to 0.26), concentrated in the
sample range 468–584. This confirms that the leakage model is correct and
the signal is present in the traces.

---

### CPA attack results

The blind CPA attack (256 hypotheses per byte, `max |Pearson r|` over all
T samples) was run on 10 000 traces with the corrected formula.
2 out of 8 bytes were correctly recovered:
```
byte 0: recovered=0xfe  |r|=0.3631  WRONG  (true=0x00)
byte 1: recovered=0x66  |r|=0.2800  WRONG  (true=0x11)
byte 2: recovered=0x22  |r|=0.3235  OK     (true=0x22)
byte 3: recovered=0x00  |r|=0.2757  WRONG  (true=0x33)
byte 4: recovered=0x44  |r|=0.2499  OK     (true=0x44)
byte 5: recovered=0x32  |r|=0.1859  WRONG  (true=0x55)
byte 6: recovered=0x11  |r|=0.1872  WRONG  (true=0x66)
byte 7: recovered=0x00  |r|=0.2927  WRONG  (true=0x77)
```

The winning hypothesis for every failing byte should correspond to a
nonce-only computation physically present in the trace window — likely
`N0 XOR N1`, which the ROUND function computes explicitly as
`s.x[4] ^= s.x[3]` before the S-box — rather than to the true
key-dependent signal. This nonce-only term should be producing a spurious
correlation stronger than the actual key-dependent leakage, effectively
masking the correct key byte.

| Notebook | Description |
|---|---|
| `Week3/cpav2.ipynb` | CPA using HW model on S-box intermediate t.x[4] — partially works (2/8 bytes), dominated by nonce spike |
---
## Week 4

### Automatic Synchronizer

The professor suggested using a **nonce-only instruction as a timing
anchor** to identify the search window automatically, without any key
knowledge. The idea: the instruction `s.x[4] ^= s.x[3]` XORs two known
nonce words and produces a strong, key-independent power spike that can
be located by correlation analysis.

#### Synchronizer construction

We compute the Pearson correlation between `HW(N0_lo XOR N1_lo)` — the
Hamming Weight of the 32-bit XOR of the lower halves of N0 and N1 — and
the power traces. Operating at 32-bit granularity produces approximately
4× stronger signal than byte-level analysis, yielding a sharp and
unambiguous timing reference.
```
sync_lo = argmax |corr( HW(N0_lo XOR N1_lo), traces )|
        = sample 496,  |r| = 0.52
```

No key knowledge is used in this computation — N0 and N1 are fully known
for every trace.

#### Search window

The search window is defined as a fixed interval after `sync_lo`:
```
WINDOW = [sync_lo + 1, sync_lo + 31] = [497, 527]
```

The window starts immediately after `sync_lo`. The width of 30 samples is conservative — wide enough to contain
the S-box leakage for all bytes without requiring any knowledge of where
exactly the peak falls. The same window is applied uniformly to all 8
bytes.

#### Results

Running the blind CPA attack with the automatic window on 360,000 traces:
```
 byte 0: recovered=0x00  |r|=0.1979  peak@s520  OK [OK]
 byte 1: recovered=0x91  |r|=0.2521  peak@s520  WRONG [X] (true=0x11)
 byte 2: recovered=0x22  |r|=0.3329  peak@s520  OK [OK]
 byte 3: recovered=0x3b  |r|=0.2489  peak@s520  WRONG [X] (true=0x33)
 byte 4: recovered=0x44  |r|=0.2409  peak@s512  OK [OK]
 byte 5: recovered=0x55  |r|=0.1808  peak@s512  OK [OK]
 byte 6: recovered=0x64  |r|=0.1907  peak@s512  WRONG [X] (true=0x66)
 byte 7: recovered=0x00  |r|=0.2897  peak@s524  WRONG [X] (true=0x77)
```

**4 out of 8 bytes correctly recovered** with no key knowledge used at
any stage.

#### Failure analysis

Bytes 1, 3 and 6 fail due to a fundamental limit of the HW model. In each
case, the winning hypothesis differs from the true key by exactly 1 bit:

    byte 1: winner=0x91, true=0x11  →  0x91 XOR 0x11 = 0x80  (bit 7)
    byte 3: winner=0x3b, true=0x33  →  0x3b XOR 0x33 = 0x08  (bit 3)
    byte 6: winner=0x64, true=0x66  →  0x64 XOR 0x66 = 0x02  (bit 1)

When two hypotheses differ by a single bit at position j, their intermediate
values differ only in that bit, so the HW difference per trace is:

    HW(intermediate(k_true)) - HW(intermediate(k_winner)) ∈ {-1, 0, +1}

This was verified empirically: the HW difference takes exactly 3 distinct
values across all 360,000 traces. The resulting correlation gap between the correct and winning hypothesis
ranges from 0.0004 (byte 6) to 0.015 (bytes 1 and 3) — too small to be reliable given the physical noise of the device. This is a structural limit of the byte-level HW model: no window adjustment, trace count increase, or joint 2-byte attack can resolve it, as the discriminating signal is intrinsically too small relative to the physical noise of the device.

Byte 7 (rank #114, winner=0x00) fails for a different reason: its true
S-box leakage falls at sample 468, before sync_lo = 496, and is therefore
outside the search window. Why this ? We are inspecting this, trying to found the instruction that cause this.

### Attempts to improve K0 recovery beyond 4/8

#### Window refinement

Following the professor's suggestion, a second synchronization anchor was
investigated to narrow the search window.
No nonce-only instruction exists after the target in the current firmware
assembly. A right anchor therefore cannot be constructed
honestly from this firmware.

#### Joint 2-byte attack

The CPA was also run attacking two bytes simultaneously (65,536 hypotheses
per pair), using the combined leakage model
`HW(intermediate_b1) + HW(intermediate_b2)`. The result is identical to
the single-byte attack: 4/8 bytes correctly recovered. The joint model does
not help because the failing bytes are blocked by the single-bit HW
discrimination problem described above — adding a second byte does not
increase the separation between hypotheses that differ by 1 bit in the
first byte.

#### Next step: nibble attack after the linear layer

As suggested by the professor, the natural next step is to attack a nibble
of the state after the linear diffusion layer, where each output bit depends
on 3 key bits (2^12 = 4,096 hypotheses per nibble). This approach should avoid
the nonce spike problem and the single-bit HW limit. However, it requires
modifying the firmware to output `s->x[2]`, `s->x[3]` and `s->x[4]` after
the ROUND call, forcing the compiler to preserve the full linear diffusion
layer in the assembly.

| Notebook | Description |
|---|---|
| `Week4/cpa_k0.ipynb` | CPA with automatic synchronizer — 4/8 bytes recovered, fails on single-bit HW discrimination limit |

## Week 5

### Nibble Attack on s->x[4] after the Linear Diffusion Layer

#### Motivation

The byte-level CPA attack on `t.x[4]` (S-box output) was limited by two
structural problems that could not be resolved by increasing the trace count
or adjusting the search window:

1. **Single-bit HW discrimination limit.** For bytes 1, 3 and 6, the winning
   hypothesis differed from the true key by exactly 1 bit. The correlation gap
   between the correct and winning hypothesis ranged from 0.0004 to 0.015 —
   too small to be reliable given the physical noise of the device.

Following the professor's suggestion, we attacked a nibble (4 bits) of the
state **after the linear diffusion layer**, where each output bit depends on
3 key bits instead of 1. This larger hypothesis space provides better
discrimination and the leakage occurs at a different time than the nonce spike.

---

#### Firmware Modification

The original firmware did not output `s->x[4]` after the ROUND call. As a
result, the compiler treated the linear diffusion of x4 as dead code and
eliminated it entirely during optimization. The fix was to add:

```c
STOREBYTES(out + 16, s.x[4], 8);
```

to the output sent via SimpleSerial, forcing the compiler to preserve the
full linear diffusion of x4 in the assembly. New traces were then acquired
with this modified firmware.

---

#### Attack Target

The linear diffusion layer of ASCON computes:

```
s->x[4][i] = t.x[4][i] ^ t.x[4][(i+7) % 64] ^ t.x[4][(i+41) % 64]
```

where `t.x[4]` is the S-box output:

```
t.x[4] = (N0 ^ N1) ^ (~(IV ^ N1) & K0)
```

Each output bit `s->x[4][i]` depends on **3 key bits**: K0[i], K0[(i+7)%64],
K0[(i+41)%64]. For a nibble (4 consecutive bits), the number of distinct key
bits involved is **12**, giving **2^12 = 4096 hypotheses** per nibble.

Repeating the attack over all 16 nibbles (bits 0–3, 4–7, ..., 60–63) recovers
the full 64-bit K0.

---

#### Redundancy and Majority Vote

Each bit of K0 appears in exactly **3 different nibbles** by construction of
the linear diffusion formula. Specifically, K0[j] appears in:

- the nibble attacking bit j (as the first term)
- the nibble attacking bit (j−7) % 64 (as the second term)
- the nibble attacking bit (j−41) % 64 (as the third term)

Each nibble produces an independent vote for each key bit it covers. The
final value of each K0 bit is determined by **majority vote** across the 3
nibbles that cover it. This provides robustness: even if one nibble recovers
a bit incorrectly, the other two correct votes override it.

---

#### Honest Search Window Derivation

**Anchor.**
The synchronization anchor `sync_lo` is found by correlating `HW(N0_lo XOR N1_lo)`
with the power traces — no key knowledge required. This identifies the sample
where the instruction:
```
4001f4:  eors r0, r6       ; s->x[4] ^= s->x[3]  (N0 XOR N1)
```
executes. In our traces: `sync_lo = 456`.

**Lower bound — `sync_lo + 160`.**
From the `.lss`, the linear diffusion of `s->x[4]` begins at:
```
400282:  lsrs r5, r3, #7   ; first instruction of ROR(t.x[4], 7)
```
Between the anchor (`0x4001f4`) and this instruction (`0x400282`) there are
40 ARM instructions. The SAM4S runs at 7.36 MHz and the ChipWhisperer Husky
samples at 4× the target clock, so each instruction corresponds to 4 samples:

```
40 instructions × 4 samples/instruction = 160 samples
WIN_S = sync_lo + 160 = 616
```

**Upper bound — sample 999.**
From the `.lss`, the last instruction that writes the final value of
`s->x[4]_lo` into register r8 is:
```
4002ac:  eor.w r8, r8, r2  ; final write of s->x[4]_lo
```
Immediately after, `trigger_low()` is called. By the ARM AAPCS calling
convention, r8 is a callee-saved register — `trigger_low` and all functions
it calls internally use only r0–r5 and never modify r8. Therefore r8 remains
loaded with the key-dependent value for the entire remainder of the trace.

The firmware is structured as:
```c
trigger_high();
ROUND(&s, 0xf0);
trigger_low();
```
The acquisition window contains exactly `ROUND` + `trigger_low` and nothing
else. The trace ends at sample 999 by construction — this is the physical
limit of the 1000-sample acquisition window. No key knowledge is used to
determine this bound.

```
WIN_S = sync_lo + 160 = 616
WIN_E = 999
Width = 384 samples
```

---

#### Results

The attack was run on **30,000 traces** with the honest window derived above.
Per-nibble results:

| Nibble | Peak \|r\| | Bits OK |
|--------|-----------|---------|
| 0–3    | 0.0777    | 12/12   |
| 4–7    | 0.1430    | 12/12   |
| 8–11   | 0.1377    | 12/12   |
| 12–15  | 0.1517    | 12/12   |
| 16–19  | 0.1326    | 12/12   |
| 20–23  | 0.1602    | 12/12   |
| 24–27  | 0.1393    | 12/12   |
| 28–31  | 0.1500    | 12/12   |
| 32–35  | 0.1592    | 7/12    |
| 36–39  | 0.1815    | 10/12   |
| 40–43  | 0.2148    | 9/12    |
| 44–47  | 0.2738    | 12/12   |
| 48–51  | 0.2825    | 12/12   |
| 52–55  | 0.1898    | 9/12    |
| 56–59  | 0.2650    | 12/12   |
| 60–63  | 0.2651    | 12/12   |

K0 reconstruction after majority vote:

```
byte 0: recovered=0x00  true=0x00  OK
byte 1: recovered=0x11  true=0x11  OK
byte 2: recovered=0x22  true=0x22  OK
byte 3: recovered=0x33  true=0x33  OK
byte 4: recovered=0x44  true=0x44  OK
byte 5: recovered=0x55  true=0x55  OK
byte 6: recovered=0x66  true=0x66  OK
byte 7: recovered=0x77  true=0x77  OK

K0 recovered : 0011223344556677
Total bits correct: 64/64
```

**Full K0 (64/64 bits) recovered with 30,000 traces**, compared to 360,000
traces required by the previous byte-level attack which recovered only 4/8
bytes. The attack was also verified on a randomly generated key with the
same result.

| Notebook | Description |
|---|---|
| `Week5/cpa_k0_ld.ipynb` | This notebook implements the CPA Attack described above.|
---

### Nibble Attack on s->x[1] after the Linear Diffusion Layer

#### Motivation

With K0 fully recovered, the natural target for K1 is s->x[1] after the
linear diffusion layer. The t.x[2] and t.x[3] routes were ruled out due to
complement symmetry: flipping all K1 bits produces an identical HW
distribution, making the correct and wrong hypothesis indistinguishable by
correlation. t.x[1] does not suffer from this problem because K0 is known
and breaks the symmetry — flipping K1[i] changes the intermediate only when
N0[i] differs from the K0[i]-dependent mask, which varies across traces.
t.x[3] does not contain any portion of K1.

---

#### Attack Target

The linear diffusion layer of ASCON computes:

```
s->x[1][i] = t.x[1][i] ^ t.x[1][(i+61) % 64] ^ t.x[1][(i+39) % 64]
```

where `t.x[1]` is the S-box output:

```
t.x[1] = K0 ^ (~(K1 ^ KO) & N0)
```

For a nibble (4 consecutive bits), the number of distinct K1 bits involved
is normally 12. However, a structural collision reduces this to **11** for
every nibble: within any nibble starting at position n, the term
(n + 3 + 61) % 64 = n causes bit n to be reached by both i=0 with delta=0
and i=3 with delta=61 inside the same nibble. This gives
**2^11 = 2048 hypotheses** per nibble, making the attack approximately
twice as fast as the K0 attack.

---


#### Honest Search Window Derivation

**Anchor.**
The same synchronization anchor `sync_lo` used for K0 is reused here,
derived from correlating `HW(N0_lo XOR N1_lo)` with the power traces —
no key knowledge required. In our traces: `sync_lo = 456`.

**Lower bound — `sync_lo + 116`.**
From the `.lss`, the linear diffusion of `s->x[1]` begins at:

```
400260:  lsls r6, r1, #3   ; first instruction of ROR(t.x[1], 61)
```

Between the anchor (`0x4001f4`) and this instruction there are 29 ARM
instructions:

```
29 instructions × 4 samples/instruction = 116 samples
WIN_S = sync_lo + 116 = 572
```

The attribution of `0x400260` to x[1] (and not x[0], which is computed
immediately before) follows from the shift constant. ROR(t.x[0], 19) and
ROR(t.x[0], 28) decompose into shifts of #13/#19 and #4/#28 on a 32-bit
register pair — none uses #3. ROR(t.x[1], 61) by contrast is a left rotate
by 3, whose first partial product is r1 << 3, matching exactly the
`lsls r6, r1, #3` at `0x400260`.

**Upper bound — sample 999.**
The final writes to r6 (x[1]_hi) and r9 (x[1]_lo) are established by
tracing all instructions that modify them in the x[1] diffusion block:

```
400260:  lsls  r6, r1, #3          ; r6  = t.x[1]_hi << 3
40026c:  orr.w r6, r6, r0, lsr #29 ; r6 |= ROR(t.x[1], 61)_hi
40027c:  eors  r6, r5              ; r6 ^= ROR(t.x[1], 39)_hi
400284:  eors  r6, r1              ; r6 ^= t.x[1]_hi  ← final write

400268:  mov.w r9, r0, lsl #3      ; r9  = t.x[1]_lo << 3
400278:  orr.w r9, r9, r1, lsr #29 ; r9 |= ROR(t.x[1], 61)_lo
40027e:  eor.w r9, r9, ip          ; r9 ^= ROR(t.x[1], 39)_lo
400294:  eor.w r9, r9, r0          ; r9 ^= t.x[1]_lo  ← final write
```

After `0x400294`, ROUND returns to init_round1, which immediately calls
`trigger_low()` at `0x4002b0`. The acquisition window is closed by
trigger_low and the trace ends at sample 999 by construction. r6 and r9
therefore hold s->x[1]_hi and s->x[1]_lo — both key-dependent — for every
remaining sample from `0x400294` until the trace ends.

```
WIN_S = sync_lo + 116 = 572
WIN_E = 999
Width = 427 samples
```

---

#### Redundancy and Majority Vote

Each bit of K1 is covered by 3 nibbles via the three rotation offsets
[0, 61, 39], with the exception of bits at positions j where j % 4 == 0,
which receive only 2 votes due to the structural collision described above.
For bits with 3 votes, the majority determines the recovered value. For
bits with 2 votes, the hypothesis with higher accumulated peak |r| is selected.

---

#### Results

The attack was run on **30,000 traces** with the honest window derived above.
Per-nibble results:

| Nibble | Peak \|r\| | Bits OK |
|--------|-----------|---------|
| 0–3    | 0.0672    | 10/11   |
| 4–7    | 0.0882    | 10/11   |
| 8–11   | 0.1390    | 11/11   |
| 12–15  | 0.1056    | 11/11   |
| 16–19  | 0.0865    | 11/11   |
| 20–23  | 0.0783    | 9/11    |
| 24–27  | 0.1073    | 11/11   |
| 28–31  | 0.0576    | 8/11    |
| 32–35  | 0.0713    | 8/11    |
| 36–39  | 0.1105    | 10/11   |
| 40–43  | 0.1632    | 11/11   |
| 44–47  | 0.1562    | 11/11   |
| 48–51  | 0.1475    | 11/11   |
| 52–55  | 0.1455    | 11/11   |
| 56–59  | 0.1552    | 11/11   |
| 60–63  | 0.1307    | 11/11   |

K1 reconstruction after majority vote:

```
byte 0: recovered=0x6d  true=0x6d  OK
byte 1: recovered=0xcd  true=0xcd  OK
byte 2: recovered=0x5b  true=0x5b  OK
byte 3: recovered=0x54  true=0x54  OK
byte 4: recovered=0xaa  true=0xaa  OK
byte 5: recovered=0x03  true=0x03  OK
byte 6: recovered=0x27  true=0x27  OK
byte 7: recovered=0x78  true=0x78  OK

K1 recovered : 8899AABBCCDDEEFF
Total bits correct: 64/64
```

**Full K1 (64/64 bits) recovered with 30,000 traces.** Combined with the K0
result, the complete 128-bit secret key is recovered from 30,000 traces per
stage, with no key knowledge used at any point in the derivation.

| Notebook | Description |
|---|---|
| `Week5/cpa_k1_ld.ipynb` | This notebook implements the CPA Attack described above.|

#### Keys Used

| Label | Value |
|---|---|
| Development key | `00112233445566778899AABBCCDDEEFF` |
| Random key 1 | `0926A8614424DB0C6DCD5B54AA032778` |
| Random key 2 | `6DCD5B54AA0327780926A8614424DB0C` |



#### Blind Validation

To confirm that the attack generalises beyond the development key, a
blind version of the notebook (`Week5/cpa_blind_attack.ipynb`) was produced.
This notebook loads traces from a separate directory (`cpa_traces_fresh`),
runs the full K0 and K1 nibble attack pipeline, and prints the recovered
128-bit key. The true key is never loaded, imported, or referenced at any
point in the notebook — no comparison with ground truth is made and no
key-derived parameter is used.

The blind notebook was run against three independent keys, each with a
fresh set of 30,000 traces. The full 128-bit key was recovered correctly
in all three cases, confirming that the nibble-level CPA attack on the
linear diffusion layer is robust across keys and does not rely on any
property specific to the development key.

#### Minimum Traces to Disclose (MTD)

The minimum number of traces required was evaluated empirically across
multiple keys using binary search. For all keys tested, 21,500 traces
were sufficient for full 128-bit key recovery. Below this threshold,
the attack fails on the weakest nibble (4–7 of K0), which produces an
insufficient correlation peak for certain key values, causing the
majority vote to return an incorrect bit. Acquisition of 21,500 traces
takes under 9 minutes on the ChipWhisperer Husky at the sampling rate
used, confirming that the attack is practical with a minimal physical
access budget.