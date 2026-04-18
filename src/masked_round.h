#ifndef MASKED_ROUND_H_
#define MASKED_ROUND_H_

#include "masked_ascon.h"
#include "mask.h"

/*
 * MASKED_ROUND: one round of the ASCON permutation on a masked state.
 *
 * This is a direct translation of ROUND() in round.h.  Every operation
 * on uint64_t values is replaced by the corresponding secure gadget from
 * mask.{c,h}.  The parameter C is a public round constant.
 *
 * -----------------------------------------------------------------------
 * Security of the S-box (chi layer) composition
 * -----------------------------------------------------------------------
 * The chi layer computes five AND operations:
 *
 *   t[0] = s[0] ^ (~s[1] & s[2])
 *   t[1] = s[1] ^ (~s[2] & s[3])
 *   t[2] = s[2] ^ (~s[3] & s[4])
 *   t[3] = s[3] ^ (~s[4] & s[0])
 *   t[4] = s[4] ^ (~s[0] & s[1])
 *
 * Each s[i] appears in two different AND gadgets: once as a direct
 * (positive) input and once as the source of a NOT that feeds a
 * different AND.  The secure_and gadget is ISW-based and is t-SNI.
 * According to Proposition 1 of Cassiers & Standaert (IEEE TIFS 2020),
 * for the composition of t-SNI gadgets to be t-probing secure, each
 * wire feeding a non-linear gadget must come from at most one other
 * non-linear gadget, or must be refreshed first.
 *
 * To satisfy this requirement at any masking order we proceed as follows:
 *
 *   1. Compute n[i] = NOT(s[i]) for all i.        (linear, PINI trivially)
 *   2. Refresh n[i] for all i.                     (5 SNI refreshes)
 *      => n[i] is now statistically independent of s[i].
 *   3. Copy s[i] into s_r[i] and refresh s_r[i].  (5 SNI refreshes)
 *      => s_r[i] is now statistically independent of s[i].
 *   4. Compute the five AND gadgets using n[i] and s_r[j] as inputs.
 *      Each AND receives two statistically independent inputs that each
 *      appear in exactly one AND gadget.
 *   5. XOR and_out[i] with s[i] (the original, untouched value).
 *      This XOR is linear and PINI trivially.
 *
 * In the simplified computation graph (Cassiers & Standaert, Def. 7),
 * all SNI refresh vertices are removed.  After removal, s[i] feeds only
 * XOR_t[i] (one path), n[i] feeds only AND_j (one path, as the refresh
 * that broke the link to s[i] is now removed too — but n[i] and s[i]
 * were separated before the refresh, the NOT being linear).  Therefore
 * for any pair of vertices there is at most one directed path (SP-NIB,
 * Def. 8), which implies the composite S-box is t-NI.
 *
 * Cost: 10 SNI refreshes per round (5 for n[i], 5 for s_r[i]).
 * -----------------------------------------------------------------------
 */
static inline void MASKED_ROUND(masked_ascon_state_t *s, uint8_t C) {

    /* addition of round constant */
    s->x[2][0] ^= C;

    /* ------------------------------------------------------------------ */
    /* 2. Pre-S-box linear layer                                          */
    /* s[0] ^= s[4];  s[4] ^= s[3];  s[2] ^= s[1]                       */
    /* All XOR, all linear, PINI trivially.                               */
    /* ------------------------------------------------------------------ */
    secure_xor_in_place(s->x[0], s->x[4]);
    secure_xor_in_place(s->x[4], s->x[3]);
    secure_xor_in_place(s->x[2], s->x[1]);

    /* ------------------------------------------------------------------ */
    /* 3. S-box (chi layer)                                               */
    /* ------------------------------------------------------------------ */

    /* Step 3a: n[i] = NOT(s[i]) — linear, no randomness needed 
       perform first the not operations usins the secure_not gadget*/
    masked_uint64_t n[5];
    secure_not(n[1], s->x[1]);
    secure_not(n[2], s->x[2]);
    secure_not(n[3], s->x[3]);
    secure_not(n[4], s->x[4]);
    secure_not(n[0], s->x[0]);

    /* Step 3b: refresh n[i] — breaks statistical link between n[i] and s[i] */
    secure_refresh(n[1]);
    secure_refresh(n[2]);
    secure_refresh(n[3]);
    secure_refresh(n[4]);
    secure_refresh(n[0]);

    /* Step 3c: s_r[i] = refreshed copy of s[i]
     * s_r[i] will be used as the positive AND input.
     * After refresh it is statistically independent of s[i],
     * so s[i] can safely be used again in step 3e without creating
     * a second path through the AND gadget. */
    masked_uint64_t s_r[5];
    masked_uint64_t_copy(s_r[1], s->x[1]); secure_refresh(s_r[1]);
    masked_uint64_t_copy(s_r[2], s->x[2]); secure_refresh(s_r[2]);
    masked_uint64_t_copy(s_r[3], s->x[3]); secure_refresh(s_r[3]);
    masked_uint64_t_copy(s_r[4], s->x[4]); secure_refresh(s_r[4]);
    masked_uint64_t_copy(s_r[0], s->x[0]); secure_refresh(s_r[0]);

    /* Step 3d: five AND gadgets
     *   and_out[0] = n[1] AND s_r[2]   (for t[0])
     *   and_out[1] = n[2] AND s_r[3]   (for t[1])
     *   and_out[2] = n[3] AND s_r[4]   (for t[2])
     *   and_out[3] = n[4] AND s_r[0]   (for t[3])
     *   and_out[4] = n[0] AND s_r[1]   (for t[4])
     * Each AND input appears in exactly one AND gadget.             */
    masked_uint64_t and_out[5];
    secure_and(and_out[1], n[2], s_r[3]);
    secure_and(and_out[2], n[3], s_r[4]);
    secure_and(and_out[3], n[4], s_r[0]);
    secure_and(and_out[4], n[0], s_r[1]);
    secure_and(and_out[0], n[1], s_r[2]);

    /* Step 3e: t[i] = s[i] XOR and_out[i] — linear, PINI trivially */
    masked_uint64_t t[5];
    secure_xor(t[1], s->x[1], and_out[1]);
    secure_xor(t[2], s->x[2], and_out[2]);
    secure_xor(t[3], s->x[3], and_out[3]);
    secure_xor(t[4], s->x[4], and_out[4]);
    secure_xor(t[0], s->x[0], and_out[0]);

    /* ------------------------------------------------------------------ */
    /* 4. Post-S-box linear operations (from round.h)                     */
    /* t[1] ^= t[0];  t[0] ^= t[4];  t[3] ^= t[2];  t[2] = ~t[2]       */
    /* All linear, PINI trivially.                                         */
    /* ------------------------------------------------------------------ */
    secure_xor_in_place(t[1], t[0]);
    secure_xor_in_place(t[0], t[4]);
    secure_xor_in_place(t[3], t[2]);
    secure_not_in_place(t[2]);

    /* ------------------------------------------------------------------ */
    /* 5. Linear diffusion layer                                          */
    /* s[i] = t[i] XOR ROR(t[i], a) XOR ROR(t[i], b)                    */
    /* All rotations and XOR, all linear, PINI trivially.                 */
    /* Each t[i] is used three times but all uses are linear:             */
    /* no refresh needed.                                                 */
    /* ------------------------------------------------------------------ */
    masked_uint64_t tmp1, tmp2;

    /* s[0] = t[0] ^ ROR(t[0], 19) ^ ROR(t[0], 28) */
    secure_right_rotate(tmp1, t[0], 19);
    secure_right_rotate(tmp2, t[0], 28);
    secure_xor(s->x[0], t[0], tmp1);
    secure_xor_in_place(s->x[0], tmp2);

    /* s[1] = t[1] ^ ROR(t[1], 61) ^ ROR(t[1], 39) */
    secure_right_rotate(tmp1, t[1], 61);
    secure_right_rotate(tmp2, t[1], 39);
    secure_xor(s->x[1], t[1], tmp1);
    secure_xor_in_place(s->x[1], tmp2);

    /* s[2] = t[2] ^ ROR(t[2], 1) ^ ROR(t[2], 6) */
    secure_right_rotate(tmp1, t[2], 1);
    secure_right_rotate(tmp2, t[2], 6);
    secure_xor(s->x[2], t[2], tmp1);
    secure_xor_in_place(s->x[2], tmp2);

    /* s[3] = t[3] ^ ROR(t[3], 10) ^ ROR(t[3], 17) */
    secure_right_rotate(tmp1, t[3], 10);
    secure_right_rotate(tmp2, t[3], 17);
    secure_xor(s->x[3], t[3], tmp1);
    secure_xor_in_place(s->x[3], tmp2);

    /* s[4] = t[4] ^ ROR(t[4], 7) ^ ROR(t[4], 41) */
    secure_right_rotate(tmp1, t[4], 7);
    secure_right_rotate(tmp2, t[4], 41);
    secure_xor(s->x[4], t[4], tmp1);
    secure_xor_in_place(s->x[4], tmp2);
}

#endif /* MASKED_ROUND_H_ */