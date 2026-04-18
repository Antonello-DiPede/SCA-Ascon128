# Masked ASCON-128A — Branch maskHW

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
performs jsut the init phase of ASCON like that we did in **devWeek2**.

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