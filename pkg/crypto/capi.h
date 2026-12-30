#ifndef E2EE_CRYPTO_CORE_CAPI_H
#define E2EE_CRYPTO_CORE_CAPI_H

/*
 * C ABI of e2ee-crypto-core, ABI version 1.
 *
 * Written by hand from e2ee-crypto-core/src/ffi.rs; it must stay in step with
 * that file and with e2ee-crypto-core/docs/ffi-contract.md.
 *
 * Ownership: e2ee_core_alloc hands out a buffer the caller releases with
 * e2ee_core_dealloc using the same length. Every other output buffer is
 * caller-owned and is never freed by the library.
 *
 * Status codes are defined in pkg/crypto/ffi.go and must never be renumbered.
 */

#include <stddef.h>
#include <stdint.h>

uint32_t e2ee_core_abi_version(void);

int32_t e2ee_core_version(uint8_t* out, size_t out_cap);

uint8_t* e2ee_core_alloc(size_t len);

void e2ee_core_dealloc(uint8_t* ptr, size_t len);

int32_t e2ee_core_aead_seal(
    const uint8_t* key, size_t key_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t plaintext_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_aead_open(
    const uint8_t* key, size_t key_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_random_fill(uint8_t* out, size_t out_len);

#endif /* E2EE_CRYPTO_CORE_CAPI_H */
