# Semester project: power side-channel attack against ASCON

## Useful links

- The ASCON official web site (specifications, reference implementations...): https://ascon.isec.tugraz.at/
- The Chipwhisperer documentation: https://chipwhisperer.readthedocs.io/
- The Chipwhisperer tutorials (jupyter notebooks) on GitHub: https://github.com/newaetech/chipwhisperer-jupyter

# Spring2026: Side-Channel Analysis and Boolean Masking of ASCON-128A on ARM Cortex-M4

**Author:** Antonello Di Pede
**Supervisor:** Prof. Renaud Pacalet
**Institution:** EURECOM

## Overview

This project implements and evaluates a complete side-channel analysis
pipeline against the ASCON-128A authenticated encryption algorithm
(NIST SP 800-232), running on a SAM4S ARM Cortex-M4 microcontroller with
traces acquired with a ChipWhisperer Husky.

The work covers two main axes:

- **Attack**: a nibble-level Correlation Power Analysis (CPA) attack on
  the linear diffusion layer of the ASCON initialisation permutation,
  recovering the full 128-bit secret key in 21,500 power traces with no
  key knowledge used at any stage, and blind-validated on independent
  random keys.
- **Countermeasure**: a Boolean masked implementation of ASCON-128A
  following the SP-NIB composability framework (Cassiers & Standaert,
  IEEE TIFS 2020), validated up to third-order masking, ported to the
  target board, and hardened against a compiler-induced first-order
  leak via a targeted Thumb-2 assembly fix.

## Key Results

| Result | Value |
|---|---|
| Full 128-bit key recovered with | 21,500 traces |
| Masking correctness (N_shares ∈ {2,3,4}) | 650/650 assertions passed |
| First-order TVLA, unprotected vs. masked (N=2, -Os) | 1099 → 49 leaking samples |
| Compiler-induced leak (-O3, before/after fix) | max \|t\| 72.9 → 6.56 |

## Report and Presentation

- **Full report (PDF)**: [`SCA_ASCON_ReportDiPedeAntonello.pdf`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/blob/SCA-Ascon-Attack/Report/SCA_ASCON_ReportDiPedeAntonello.pdf?ref_type=heads)
- **Report source (LaTeX)**: [`Report/`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/tree/SCA-Ascon-Attack/Report?ref_type=heads)
- **Defense slides (PDF)**: [`SCA-ASCON-Slides.pdf`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/blob/SCA-Ascon-Attack/Slides/SCA-ASCON-Slides.pdf?ref_type=heads)

## Project Structure

The work is organised into four branches, each corresponding to one
phase of the project. Each branch contains its own detailed
`README.md` describing the objectives, the files used, how to reproduce
the results, and what works / what doesn't.

| Branch | Description |
|---|---|
| [`SCA-Ascon-Attack`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/tree/SCA-Ascon-Attack?ref_type=heads) | Side-channel attack on the unprotected ASCON-128A implementation. TVLA leakage localisation and nibble-level CPA recovering the full 128-bit key. |
| [`MaskedASCON_PC`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/tree/MaskedASCON_PC?ref_type=heads) | Boolean masked implementation of ASCON-128A in C (PC), following the SP-NIB composability framework. Validated up to N_shares = 4. |
| [`MaskedASCON_ChipWhisperer_HUSKY`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/tree/MaskedASCON_ChipWhisperer_HUSKY?ref_type=heads) | Porting of the masked implementation to the SAM4S target and TVLA evaluation, including the effect of compiler optimisation. |
| [`MaskedASCON_Assembly_Optimization`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/tree/MaskedASCON_Assembly_Optimization?ref_type=heads) | Diagnosis and fix of compiler-induced first-order leakage via a targeted Thumb-2 inline assembly fix. |

## Dataset

The power traces used throughout this project are publicly available on
Zenodo: [10.5281/zenodo.19814219](https://doi.org/10.5281/zenodo.19814219)

## Getting Started

If you are a student continuing this work, start by reading the full 
[`report`](https://gitlab.eurecom.fr/renaud.pacalet/sca-ascon/-/blob/SCA-Ascon-Attack/Report/SCA_ASCON_ReportDiPedeAntonello.pdf?ref_type=heads) for the overall context and results, then move to the
branch corresponding to the part you want to extend — each branch
README explains exactly which files are relevant and how to run the
notebooks and firmware.

For further clarifications or questions, feel free to contact me at
Antonello.Di-Pede@eurecom.fr or antonellodipede@gmail.com.