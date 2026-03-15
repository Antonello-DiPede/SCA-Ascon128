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
  git switch -c dev2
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
 
Before starting any attack, we verified that the ASCON-128a implementation produces correct output by testing it against the official KAT (Known Answer Test) vectors from `LWC_AEAD_KAT_128_128.txt`.
 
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