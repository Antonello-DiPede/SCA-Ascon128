# SCA-ASCON Project — Progress Log

## Project Goal
Mount a Side-Channel Attack (SCA) based on power consumption against a software implementation of the **ASCON** cryptographic algorithm running on an ARM Cortex-M4 processor (SAM4S).

**Hardware:**
- **ChipWhisperer Husky** — digital oscilloscope, 200 Msps
- **CW313** — interface board (red)
- **SAM4S ARM Target Board** — victim target (blue/green), Cortex-M4 @ 24 MHz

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

**Results:** 100 traces acquired, shape `(100, 9000)` — 9000 samples at 97 Msps (4× the 24 MHz target clock). Saved to `traces_ascon.npz`.

#### Power Trace Example

![Power trace #0 — ASCON-AEAD128 encryption](images/power_trace0.png)