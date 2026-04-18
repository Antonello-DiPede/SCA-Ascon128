#ifndef MASKED_AEAD_H_
#define MASKED_AEAD_H_

#include "mask.h"
#include "api.h"

/*
 * Masked ASCON-128A AEAD.
 *
 * These functions implement ASCON-128A authenticated encryption and
 * decryption with Boolean masking of the secret key.
 *
 * I/O contract (following Prof. Pacalet's specification):
 *
 *   Sensitive inputs  : the 128-bit key, split into two 64-bit halves K0
 *                       (bytes 0-7) and K1 (bytes 8-15), both received
 *                       already masked by the caller.  The implementation
 *                       never touches the unmasked key.
 *
 *   Public inputs     : nonce (npub), associated data (ad), plaintext (m)
 *                       for encryption, ciphertext (c) for decryption.
 *                       These are passed and used in their unmasked form.
 *
 *   Public outputs    : ciphertext (c) and authentication tag for
 *                       encryption; plaintext (m) for decryption.
 *                       These are output unmasked.
 *
 * The caller is responsible for masking K0/K1 with mask() before calling
 * these functions, and for any unmasking of sensitive outputs if needed.
 */

/**
 * @brief Masked ASCON-128A authenticated encryption.
 *
 * @param[out] c      output buffer for ciphertext + tag (mlen + CRYPTO_ABYTES)
 * @param[out] clen   length of c
 * @param[in]  m      plaintext (public)
 * @param[in]  mlen   plaintext length in bytes
 * @param[in]  ad     associated data (public, may be NULL if adlen == 0)
 * @param[in]  adlen  associated data length in bytes
 * @param[in]  nsec   unused (ASCON-128A has no secret nonce)
 * @param[in]  npub   public nonce (CRYPTO_NPUBBYTES = 16 bytes)
 * @param[in]  K0     masked key bytes 0-7  (pre-masked by caller)
 * @param[in]  K1     masked key bytes 8-15 (pre-masked by caller)
 * @return 0 on success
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
    const masked_uint64_t K1);

/**
 * @brief Masked ASCON-128A authenticated decryption.
 *
 * @param[out] m      output buffer for plaintext (clen - CRYPTO_ABYTES)
 * @param[out] mlen   length of m
 * @param[out] nsec   unused
 * @param[in]  c      ciphertext + tag (public)
 * @param[in]  clen   ciphertext + tag length in bytes
 * @param[in]  ad     associated data (public, may be NULL if adlen == 0)
 * @param[in]  adlen  associated data length in bytes
 * @param[in]  npub   public nonce (CRYPTO_NPUBBYTES = 16 bytes)
 * @param[in]  K0     masked key bytes 0-7  (pre-masked by caller)
 * @param[in]  K1     masked key bytes 8-15 (pre-masked by caller)
 * @return 0 if tag verification succeeds, -1 otherwise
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
    const masked_uint64_t K1);

#endif /* MASKED_AEAD_H_ */