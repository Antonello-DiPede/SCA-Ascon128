#include "masked_aead.h"
#include "masked_ascon.h"
#include "masked_permutations.h"
#include "api.h"
#include "constants.h"
#include "word.h"

/*
 * Helper: initialise a masked state word from a public 64-bit value.
 * Share 0 carries the value; all other shares are 0.
 * Unmasked value = value ^ 0 ^ 0 ^ ... = value.  Correct by construction.
 * Used to convert public values such as IV, NONCE ecc in a masked form.
 */
static inline void set_public(masked_uint64_t x, uint64_t value) {
    for (size_t i = 0; i < N_SHARES; i++) x[i] = 0;
    x[0] = value;
}

/*
 * Wrapper CLEARBYTES for masked_states
 */
static inline void masked_clearbytes(masked_uint64_t x, int n) {
    for (size_t i = 0; i < N_SHARES; i++) x[i] = CLEARBYTES(x[i], n);
}

/* ======================================================================
 * Encrypt
 * ======================================================================
 * Direct translation of crypto_aead_encrypt() from aead.c.
 * Every operation on uint64_t values is replaced by the corresponding
 * masked gadget or by a share-0-only assignment for public constants.
 */
int masked_crypto_aead_encrypt(
    unsigned char* c,
    unsigned long long* clen,
    const unsigned char* m,
    unsigned long long mlen,
    const unsigned char* ad,
    unsigned long long adlen,
    const unsigned char* nsec,
    const unsigned char* npub,
    const masked_uint64_t K0,
    const masked_uint64_t K1)
{
    (void)nsec;

    /* set ciphertext size */
    *clen = mlen + CRYPTO_ABYTES;

    /* load nonce (public) */
    const uint64_t N0 = LOADBYTES(npub, 8);
    const uint64_t N1 = LOADBYTES(npub + 8, 8);

    /* ------------------------------------------------------------------
     * Initialization
     *
     * s.x[0] = IV        (public)
     * s.x[1] = K0        (sensitive, pre-masked)
     * s.x[2] = K1        (sensitive, pre-masked)
     * s.x[3] = N0        (public)
     * s.x[4] = N1        (public)
     * ------------------------------------------------------------------ */
    masked_ascon_state_t s;
    set_public(s.x[0], ASCON_128A_IV);
    masked_uint64_t_copy(s.x[1], K0);
    masked_uint64_t_copy(s.x[2], K1);
    set_public(s.x[3], N0);
    set_public(s.x[4], N1);

    /* initialization permutation */
    masked_P12(&s);

    /* second key XOR: s.x[3] ^= K0, s.x[4] ^= K1 */
    secure_xor_in_place(s.x[3], K0);
    secure_xor_in_place(s.x[4], K1);

    /* ------------------------------------------------------------------
     * Associated data (public)
     * All AD bytes go into share 0 only.
     * ------------------------------------------------------------------ */
    if (adlen) {
        /* full associated data blocks */
        while (adlen >= ASCON_128A_RATE) {
            s.x[0][0] ^= LOADBYTES(ad, 8);
            s.x[1][0] ^= LOADBYTES(ad + 8, 8);
            masked_P8(&s);
            ad    += ASCON_128A_RATE;
            adlen -= ASCON_128A_RATE;
        }
        /* final associated data block (partial) */
        if (adlen >= 8) {
            s.x[0][0] ^= LOADBYTES(ad, 8);
            s.x[1][0] ^= LOADBYTES(ad + 8, adlen - 8);
            s.x[1][0] ^= PAD(adlen - 8);
        } else {
            s.x[0][0] ^= LOADBYTES(ad, adlen);
            s.x[0][0] ^= PAD(adlen);
        }
        masked_P8(&s);
    }

    /* domain separation (public constant → share 0 only) */
    s.x[4][0] ^= DSEP();

    /* ------------------------------------------------------------------
     * Plaintext processing (public input, ciphertext output)
     *
     * For each block:
     *   1. XOR public plaintext into share 0 of state.
     *   2. Unmask to get ciphertext word (ciphertext is not sensitive).
     *   3. Store ciphertext bytes.
     *   4. Run permutation on masked state.
     * ------------------------------------------------------------------ */

    /* full plaintext blocks */
    while (mlen >= ASCON_128A_RATE) {
        s.x[0][0] ^= LOADBYTES(m, 8);
        s.x[1][0] ^= LOADBYTES(m + 8, 8);
        uint64_t c0, c1;
        unmask(&c0, s.x[0]);
        unmask(&c1, s.x[1]);
        STOREBYTES(c,     c0, 8);
        STOREBYTES(c + 8, c1, 8);
        masked_P8(&s);
        m    += ASCON_128A_RATE;
        c    += ASCON_128A_RATE;
        mlen -= ASCON_128A_RATE;
    }

    /* final plaintext block (partial, mlen < ASCON_128A_RATE) */
    if (mlen >= 8) {
        /* at least one full word in x[0], partial word in x[1] */
        s.x[0][0] ^= LOADBYTES(m, 8);
        s.x[1][0] ^= LOADBYTES(m + 8, mlen - 8);
        uint64_t c0, c1;
        unmask(&c0, s.x[0]);
        unmask(&c1, s.x[1]);
        STOREBYTES(c,     c0, 8);
        STOREBYTES(c + 8, c1, mlen - 8);
        s.x[1][0] ^= PAD(mlen - 8);
    } else {
        /* partial word in x[0] only */
        s.x[0][0] ^= LOADBYTES(m, mlen);
        uint64_t c0;
        unmask(&c0, s.x[0]);
        STOREBYTES(c, c0, mlen);
        s.x[0][0] ^= PAD(mlen);
    }
    m += mlen;
    c += mlen;   /* advance past the final ciphertext bytes */

    /* ------------------------------------------------------------------
     * Finalization
     * s.x[2] ^= K0, s.x[3] ^= K1, P12, s.x[3] ^= K0, s.x[4] ^= K1
     * ------------------------------------------------------------------ */
    secure_xor_in_place(s.x[2], K0);
    secure_xor_in_place(s.x[3], K1);
    masked_P12(&s);
    secure_xor_in_place(s.x[3], K0);
    secure_xor_in_place(s.x[4], K1);

    /* output tag (not sensitive: unmask and store) */
    uint64_t t0, t1;
    unmask(&t0, s.x[3]);
    unmask(&t1, s.x[4]);
    STOREBYTES(c,     t0, 8);
    STOREBYTES(c + 8, t1, 8);

    return 0;
}

/* ======================================================================
 * Decrypt
 * ======================================================================
 * Direct translation of crypto_aead_decrypt() from aead.c.
 */
int masked_crypto_aead_decrypt(
    unsigned char* m,
    unsigned long long* mlen,
    unsigned char* nsec,
    const unsigned char* c,
    unsigned long long clen,
    const unsigned char* ad,
    unsigned long long adlen,
    const unsigned char* npub,
    const masked_uint64_t K0,
    const masked_uint64_t K1)
{
    (void)nsec;

    if (clen < CRYPTO_ABYTES) return -1;

    /* set plaintext size */
    *mlen = clen - CRYPTO_ABYTES;

    /* load nonce (public) */
    const uint64_t N0 = LOADBYTES(npub, 8);
    const uint64_t N1 = LOADBYTES(npub + 8, 8);

    /* ------------------------------------------------------------------
     * Initialization (identical to encrypt)
     * ------------------------------------------------------------------ */
    masked_ascon_state_t s;
    set_public(s.x[0], ASCON_128A_IV);
    masked_uint64_t_copy(s.x[1], K0);
    masked_uint64_t_copy(s.x[2], K1);
    set_public(s.x[3], N0);
    set_public(s.x[4], N1);

    masked_P12(&s);
    secure_xor_in_place(s.x[3], K0);
    secure_xor_in_place(s.x[4], K1);

    /* ------------------------------------------------------------------
     * Associated data (identical to encrypt)
     * ------------------------------------------------------------------ */
    if (adlen) {
        while (adlen >= ASCON_128A_RATE) {
            s.x[0][0] ^= LOADBYTES(ad, 8);
            s.x[1][0] ^= LOADBYTES(ad + 8, 8);
            masked_P8(&s);
            ad    += ASCON_128A_RATE;
            adlen -= ASCON_128A_RATE;
        }
        if (adlen >= 8) {
            s.x[0][0] ^= LOADBYTES(ad, 8);
            s.x[1][0] ^= LOADBYTES(ad + 8, adlen - 8);
            s.x[1][0] ^= PAD(adlen - 8);
        } else {
            s.x[0][0] ^= LOADBYTES(ad, adlen);
            s.x[0][0] ^= PAD(adlen);
        }
        masked_P8(&s);
    }

    /* domain separation */
    s.x[4][0] ^= DSEP();

    /* ------------------------------------------------------------------
     * Ciphertext processing
     *
     * Ciphertext is public. Plaintext = unmask(state) XOR ciphertext.
     * After decryption, the state is replaced by the ciphertext block
     * (public value: encoded with share 0 = value, others = 0).
     *
     * For the final partial block, the state update uses CLEARBYTES
     * (linear, applied share-by-share) followed by OR and XOR with
     * public constants (share 0 only), as proven safe in the header
     * of masked_round.h.
     * ------------------------------------------------------------------ */
    clen -= CRYPTO_ABYTES;

    /* full ciphertext blocks */
    while (clen >= ASCON_128A_RATE) {
        uint64_t c0 = LOADBYTES(c, 8);
        uint64_t c1 = LOADBYTES(c + 8, 8);
        /* recover plaintext: unmask state, XOR with ciphertext */
        uint64_t s0, s1;
        unmask(&s0, s.x[0]);
        unmask(&s1, s.x[1]);
        STOREBYTES(m,     s0 ^ c0, 8);
        STOREBYTES(m + 8, s1 ^ c1, 8);
        /* replace state with ciphertext (public) */
        set_public(s.x[0], c0);
        set_public(s.x[1], c1);
        masked_P8(&s);
        m    += ASCON_128A_RATE;
        c    += ASCON_128A_RATE;
        clen -= ASCON_128A_RATE;
    }

    /* final ciphertext block (partial, clen < ASCON_128A_RATE) */
    if (clen >= 8) {
        uint64_t c0 = LOADBYTES(c, 8);
        uint64_t c1 = LOADBYTES(c + 8, clen - 8);
        /* recover plaintext */
        uint64_t s0, s1;
        unmask(&s0, s.x[0]);
        unmask(&s1, s.x[1]);
        STOREBYTES(m,     s0 ^ c0, 8);
        STOREBYTES(m + 8, s1 ^ c1, clen - 8);
        /* update state:
         *   s.x[0] = c0  (public)
         *   s.x[1] = CLEARBYTES(s.x[1], clen-8) | c1 ^ PAD(clen-8)
         *
         * CLEARBYTES is linear → apply share-by-share.
         * c1 and PAD occupy the cleared bytes → OR/XOR into share 0 only. */
        set_public(s.x[0], c0);
        masked_clearbytes(s.x[1], clen - 8);
        s.x[1][0] |= c1;
        s.x[1][0] ^= PAD(clen - 8);
    } else {
        uint64_t c0 = LOADBYTES(c, clen);
        /* recover plaintext */
        uint64_t s0;
        unmask(&s0, s.x[0]);
        STOREBYTES(m, s0 ^ c0, clen);
        /* update state:
         *   s.x[0] = CLEARBYTES(s.x[0], clen) | c0 ^ PAD(clen) */
        masked_clearbytes(s.x[0], clen);
        s.x[0][0] |= c0;
        s.x[0][0] ^= PAD(clen);
    }
    m += clen;
    c += clen;   /* c now points to the received tag */

    /* ------------------------------------------------------------------
     * Finalization (identical to encrypt)
     * ------------------------------------------------------------------ */
    secure_xor_in_place(s.x[2], K0);
    secure_xor_in_place(s.x[3], K1);
    masked_P12(&s);
    secure_xor_in_place(s.x[3], K0);
    secure_xor_in_place(s.x[4], K1);

    /* compute expected tag */
    uint64_t t0, t1;
    unmask(&t0, s.x[3]);
    unmask(&t1, s.x[4]);
    uint8_t tag[16];
    STOREBYTES(tag,     t0, 8);
    STOREBYTES(tag + 8, t1, 8);

    /* constant-time tag comparison (same as reference implementation) */
    int result = 0;
    for (int i = 0; i < CRYPTO_ABYTES; ++i) result |= c[i] ^ tag[i];
    result = (((result - 1) >> 8) & 1) - 1;

    return result;
}