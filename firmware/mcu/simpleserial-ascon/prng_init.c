#include <stdint.h>
#include "mask.h"
#include "prng_init.h"

/*
 * ARM Cortex-M4 hardware registers used for seed generation.
 *
 * DWT (Data Watchpoint and Trace) cycle counter:
 *   - 32-bit counter that increments every CPU clock cycle.
 *   - Must be enabled via CoreDebug_DEMCR before use.
 *   - On SAM4S at 120 MHz, wraps every ~35 seconds.
 *
 * SysTick current value register:
 *   - 24-bit countdown timer, typically configured by the CW HAL.
 *   - Provides an independent timing source.
 */
#define COREDEBUG_DEMCR  (*((volatile uint32_t *)0xE000EDFC))
#define COREDEBUG_TRCENA (1UL << 24)

#define DWT_CTRL         (*((volatile uint32_t *)0xE0001000))
#define DWT_CYCCNT       (*((volatile uint32_t *)0xE0001004))
#define DWT_CYCCNTENA    (1UL << 0)

#define SYST_CVR         (*((volatile uint32_t *)0xE000E018))

/*
 * splitmix64: a fast, high-quality 64-bit hash used to mix the raw
 * hardware readings into the xoshiro256** seed state.
 * (Sebastiano Vigna, http://xoshiro.di.unimi.it/splitmix64.c)
 *
 * xoshiro256** requires a non-zero seed state. splitmix64 guarantees
 * a good statistical distribution even from low-entropy inputs.
 */
static uint64_t splitmix64(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

/*
 * Read CYCCNT and SysTick together to get correlated but timing-dependent
 * entropy. The two timers run at different rates so their combination
 * is harder to predict than either alone.
 */
static uint64_t read_hardware_time(void)
{
    uint32_t cyc = DWT_CYCCNT;
    uint32_t sys = SYST_CVR;
    return ((uint64_t)cyc << 32) | (uint64_t)sys;
}

void prng_init(void)
{
    /* Enable DWT cycle counter (requires trace enable in CoreDebug) */
    COREDEBUG_DEMCR |= COREDEBUG_TRCENA;
    DWT_CYCCNT       = 0;
    DWT_CTRL        |= DWT_CYCCNTENA;

    /*
     * Take four hardware readings separated by deliberate delays.
     * The delays are volatile to prevent the compiler from optimising
     * them away. Each iteration consumes a different number of cycles
     * depending on the pipeline state, introducing small variations
     * between readings.
     */
    uint64_t raw[4];

    raw[0] = read_hardware_time();
    for (volatile uint32_t i = 0; i < 97;  i++);

    raw[1] = read_hardware_time();
    for (volatile uint32_t i = 0; i < 211; i++);

    raw[2] = read_hardware_time();
    for (volatile uint32_t i = 0; i < 347; i++);

    raw[3] = read_hardware_time();

    /*
     * Mix the raw readings through splitmix64.
     * The initial state XORs raw[0] with a fixed odd constant to ensure
     * a non-trivial starting point even if CYCCNT is 0 (e.g., first
     * call immediately after reset).
     */
    uint64_t sm = raw[0] ^ UINT64_C(0x3141592653589793);
    uint64_t s[4];
    s[0] = splitmix64(&sm) ^ raw[0];
    s[1] = splitmix64(&sm) ^ raw[1];
    s[2] = splitmix64(&sm) ^ raw[2];
    s[3] = splitmix64(&sm) ^ raw[3];

    /*
     * xoshiro256** must not be seeded with all-zeros.
     * This can only happen if all hardware reads return 0 AND splitmix64
     * produces 0, which is astronomically unlikely but we guard anyway.
     */
    if ((s[0] | s[1] | s[2] | s[3]) == 0) {
        s[0] = UINT64_C(0xdeadbeefcafe0001);
        s[1] = UINT64_C(0x1234567890abcdef);
        s[2] = UINT64_C(0xfedcba9876543210);
        s[3] = UINT64_C(0x0f1e2d3c4b5a6978);
    }

    seed(s);
}
