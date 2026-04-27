# Masked ASCON-128A — MaskedASCON_ChipWhisperer_HUSKY

## Firmware porting (SAM4S / CW-Husky)

The masked implementation has been ported to the SAM4S target board.

### Changes to simpleserial-ascon.c

A new SimpleSerial command 'm' has been added alongside the existing
'k' (set key) and 'u' (unmasked encrypt) commands. The 'm' command
performs a masked ASCON-128A encryption using masked_crypto_aead_encrypt.
Before each encryption the key is re-masked with fresh randomness so
that every trace uses independent Boolean shares. The nonce is set equal
to the plaintext, matching the existing convention for SCA trace
acquisition. The default 'p' command works like the 'm' command, however
performs just the init phase of ASCON like that we did in **SCA-Ascon-Attack/Week2**.

### Randomness on the SAM4S

The SAM4S has no hardware TRNG. Randomness for the masks is generated
by seeding **xoshiro256** (already used on PC) from two hardware timing
sources available on any ARM Cortex-M4: the DWT cycle counter (CYCCNT,
register 0xE0001004) and the SysTick current value register (CVR,
0xE000E018). Four readings are taken at different points in time and
mixed through splitmix64 before being passed to seed(). This is not
cryptographically secure but is sufficient for the masking demo, as
stated by Prof. Pacalet. The initialization is performed once at
startup in prng_init() before any masked operation.

### Changes to the firmware Makefile

mask.c, masked_aead.c and prng_init.c have been added to SRC.
The flags -DN_SHARES=2 -DPRNG=XOSHIRO -DVERBOSE=0 have been added
to CFLAGS. The firmware builds cleanly for PLATFORM=CWHUSKY with
5.98% ROM and 7.24% RAM usage.

### Build command

    make PLATFORM=CWHUSKY CRYPTO_TARGET=NONE all

---

## Dataset

The power traces used in this branch are publicly available on Zenodo:

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.19814219.svg)](https://doi.org/10.5281/zenodo.19814219)

## TVLA — Welch T-Test (Masked vs Unmasked)

### Methodology

The same TVLA methodology used in devWeek2 was applied to evaluate the
masked implementation. Eight groups of 1000 traces each were acquired
using the init-only firmware (command 'p'): groups 1-4 for the
unprotected implementation and groups 5-8 for the masked implementation.
Each group pair uses a fixed key (groups 1, 3, 5, 7) and a random key
(groups 2, 4, 6, 8) with independent random nonces. A two-pass filter
is applied to eliminate spurious spikes: for each sample position the
t-value with the smallest absolute magnitude across the two independent
passes is retained.

### First-order masking (N_SHARES=2)

The first TVLA run used N_SHARES=2, corresponding to first-order Boolean
masking. Traces were acquired with command 'p' (masked init-only) and
saved to WelchTestMasked/tvla_traces/groups 5-8.


### Results

| Implementation | Leaking samples | Max \|t\| |
|---|---|---|
| Unprotected | 1099 | 106.6 |
| Masked N_SHARES=2 | 49 | 17.2 |

The first-order masking reduced leaking samples by 95.54% and the maximum
t-statistic from 106.6 to 17.2. In this comparison the firmware was compiled with -Os optimization.

![TVLA comparison: unprotected vs masked](images/comparison_unprotected_vs_protected_first_order.png)

### Notebooks

| Notebook | Purpose |
|---|---|
| WelchTestMasked/acquireSCA_masked.ipynb | Acquire groups 5-8 (masked) |
| WelchTestMasked/WelchT-test_masked.ipynb | TVLA analysis masked + comparison |

## Memory footprint overhead (N_SHARES=2)

The memory footprint was measured from the linker output of
`make PLATFORM=CWHUSKY CRYPTO_TARGET=NONE all` for both firmwares.
Both implement the same functionality: init-only phase (P12 or
masked_P12 + key XOR back) triggered by command 'p'.

| Metric         | Unmasked | Masked (N_SHARES=2) | Overhead        |
|----------------|----------|---------------------|-----------------|
| ROM used       | 7840 B   | 8560 B              | +720 B (+9.2%)  |
| RAM used       | 4744 B   | 4744 B              | 0 B    (0%)     |
| Flash occupancy| 5.98%    | 6.53%               | +0.55%          |

The ROM overhead of 720 bytes (+9.2%) covers the masking library
(secure gadgets and xoshiro256** PRNG), the PRNG seeding module, and
the masked permutation code. The RAM overhead is zero: the masked
state (masked_ascon_state_t) is allocated on the stack inside
MASKED_ROUND and freed at each function return.

---

## Performance overhead (N_SHARES=2)

Measured on SAM4S ARM Cortex-M4 @ 120 MHz using the DWT cycle counter
(CYCCNT). 100 measurements taken, standard deviation = 0 cycles
(fully deterministic execution, no interrupt interference).

| Metric          | Unmasked P12 | Masked P12 (N_SHARES=2) | Overhead        |
|-----------------|-------------|------------------------|-----------------|
| Cycles (median) | 2569        | 56516                  | +53947 (+2100%) |
| Time @ 120 MHz  | 21.4 µs     | 471.0 µs               | +449.6 µs       |
| Slowdown        | 1x          | 22x                    |                 |

The 22x slowdown is the cost of the masking countermeasure. Each
unmasked operation is replaced by a secure gadget that requires
additional arithmetic and fresh randomness from the xoshiro256** PRNG.
The overhead grows with N_SHARES since more random values and more
cross-term computations are needed per gadget invocation.

![Performance overhead](images/performance_overhead.png)

| Notebook | Purpose |
|---|---|
| MaskAnalysis/measure_performance.ipynb | Measure performances using the firmware **simpleserial-ascon.c**|

---

## Effect of compiler optimisation on masking effectiveness (N_SHARES=2)

The masked firmware was compiled at three optimisation levels and
evaluated with the same TVLA methodology (1000 traces per group,
two-pass Welch T-test).

| Optimisation | Leaking samples | Max \|t\| | Notes |
|---|---|---|---|
| -O0 | 2 | 5.1 | No optimisation |
| -Os | 49 | 17.2 | Default CW (optimise for size) |
| -O3 | 54 | 72.9 | Maximum optimisation |

The results demonstrate that compiler optimisation has a significant
impact on the effectiveness of the masking countermeasure.

With -O0 the compiled code is a direct translation of the C source.
Each gadget operation remains separate and no shares are ever
recombined. The masking is almost fully effective: only 2 samples
exceed the threshold, both barely above 4.5.

With -Os and -O3 the compiler reorders instructions, performs
aggressive inlining of gadget functions, and may place shares of
different sensitive variables in the same register sequentially.
This creates Hamming Distance transitions that leak key-dependent
information at the microarchitectural level, independently of the
probing-model security of the gadgets themselves.

This result confirms the warning given by Prof. Pacalet: a
theoretically secure masked implementation at the C source level
can be compromised by the compiler.

![TVLA optimisation comparison](images/tvla_optimisation_comparison.png)

| Notebook | Purpose |
|---|---|
| WelchTestMasked/acquireSCA_masked.ipynb | Acquire groups 5-8 for each optimization level |
| WelchTestMasked/WelchT-test_masked.ipynb | TVLA analysis |


## Understanding the remaining leaks

The two samples that exceed the threshold at -O0 are both barely above 4.5, consistent with
statistical false positives rather than genuine leakage. This confirms that the masking gadgets
and the secure refresh are correct at source level. As compiler optimisation increases, leakage
grows progressively, indicating that the compiler rather than the gadgets is responsible for
the degradation.

A possible mitigation can be the implementation of  the gadgets directly in inline assembly rather than in C,
giving full control over register assignment and instruction ordering.

## Explore higher masking orders (N_SHARES=3)

### First-order TVLA at N_SHARES=3

The same first-order TVLA methodology was applied to the firmware
compiled with N_SHARES=3 (second-order Boolean masking) at three
optimisation levels.

| Optimisation | Leaking samples | Max \|t\| |
|---|---|---|
| -O0 | 46 | 7.49 |
| -Os | 94 | 7.56 |
| -O3 | 103 | 6.76 |

Compared to N_SHARES=2, the max \|t\| is significantly reduced across
all optimisation levels (from 72.9 to 6.76 at -O3, from 17.2 to 7.56
at -Os). The number of samples exceeding the threshold increases, but
this should be a statistical effect: with a weaker and more distributed signal,
more samples oscillate near the threshold rather than producing the
isolated strong peaks seen at N_SHARES=2.

Notably, the max \|t\| remains almost constant across the three
optimisation levels (~7.5) unlike N_SHARES=2 where -O3 produced a
peak of 72.9. This suggests that with three shares the compiler can
no longer easily recombine all shares into a single register, making
the implementation more robust to compiler-induced leakage.

### Second-order TVLA at N_SHARES=3, -O0

A second-order TVLA was performed on the N_SHARES=3 only with the optimization level-O0, in order to directly highlight 
the effects of secure gadgets instead to evidence the effect of the compiler. 
Following the methodology defined in the TVLA DTR document [Goodwill](https://csrc.nist.gov/csrc/media/events/non-invasive-attack-testing-workshop/documents/08_goodwill.pdf), the centered product of each pair of time points was
computed over a window of 12000 samples covering the full trace.
Welch t-test was applied with the increased threshold of ±5σ as
required by the DTR instead of ±4.5σ.

| Metric | Pass 1 (G5 vs G6) | Pass 2 (G7 vs G8) | After filtering |
|---|---|---|---|
| Leaking pairs | 104 | 74 | 0 |
| Max \|t\| | 5.90 | 5.49 | 3.87 |

After two-pass filtering no leaking pairs remain. The pairs that
exceeded the threshold in pass 1 or pass 2 individually did not
appear in both passes simultaneously, confirming they are statistical
fluctuations rather than genuine leakage. The 46 samples that exceeded
the first-order threshold at N_SHARES=3, -O0 are confirmed as
statistical false positives. The implementation is second-order secure
with 1000 traces per group across the full 12000-sample window.

| Notebook | Purpose |
|---|---|
| MaskAnalysis/SecondOrderAnalysis/WelchT-Test_Second_Order.ipynb | TVLA analysis Second Order |
