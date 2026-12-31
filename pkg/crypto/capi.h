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

/*
 * Ed25519 device identity keys (ADR 0004).
 *
 * A key lives inside the library and is addressed by an opaque handle: a
 * positive integer that is never reused. Private material never crosses this
 * boundary, with the single exception of e2ee_core_ed25519_export_seed, which
 * exists for the secure storage adapter alone; the caller must place the bytes
 * in protected storage and wipe its buffer with e2ee_core_wipe.
 */
int32_t e2ee_core_ed25519_keygen(uint64_t* out_handle);

int32_t e2ee_core_ed25519_key_from_seed(
    const uint8_t* seed, size_t seed_len,
    uint64_t* out_handle);

int32_t e2ee_core_ed25519_public_key(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_ed25519_sign(
    uint64_t handle,
    const uint8_t* message, size_t message_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_ed25519_export_seed(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_ed25519_key_release(uint64_t handle);

int32_t e2ee_core_ed25519_verify(
    const uint8_t* public_key, size_t public_key_len,
    const uint8_t* message, size_t message_len,
    const uint8_t* signature, size_t signature_len);

/* Overwrites a caller-owned buffer with zeros. Never allocates or frees. */
void e2ee_core_wipe(uint8_t* ptr, size_t len);

/*
 * Signal 1:1 sessions (native only; not exported by the wasm32 module).
 *
 * A device lives behind a positive integer handle that is never reused. No
 * entry point exports a private key or session secret. The pre-key bundle blob
 * (version 1, little-endian, at most 65536 bytes) is described in
 * e2ee-crypto-core/docs/ffi-contract.md.
 *
 * e2ee_core_signal_pre_key_bundle_generate and e2ee_core_signal_seal are
 * stateful: a call whose out_cap is too small has already generated keys or
 * advanced the ratchet. The caller must size its buffer from the documented
 * upper bound on the first call and must not use a sizing call followed by a
 * retry.
 *
 * e2ee_core_signal_open wipes the whole out_cap buffer and sets *out_len to 0
 * on every failure; a too-small buffer cannot report a required length.
 */
int32_t e2ee_core_signal_device_new(
    const uint8_t* account, size_t account_len,
    uint32_t device_id, uint64_t* out_handle);

int32_t e2ee_core_signal_device_release(uint64_t handle);

int32_t e2ee_core_signal_identity_public_key(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_signal_pre_key_bundle_generate(
    uint64_t handle, int64_t now_ms,
    uint32_t pre_key_id, uint32_t signed_pre_key_id, uint32_t kyber_pre_key_id,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_signal_session_initiate(
    uint64_t handle,
    const uint8_t* remote_account, size_t remote_account_len,
    uint32_t remote_device_id,
    const uint8_t* bundle, size_t bundle_len,
    int64_t now_ms);

int32_t e2ee_core_signal_seal(
    uint64_t handle,
    const uint8_t* remote_account, size_t remote_account_len,
    uint32_t remote_device_id,
    const uint8_t* plaintext, size_t plaintext_len,
    int64_t now_ms,
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t* out_kind);

int32_t e2ee_core_signal_open(
    uint64_t handle,
    const uint8_t* remote_account, size_t remote_account_len,
    uint32_t remote_device_id,
    uint8_t kind,
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

#endif /* E2EE_CRYPTO_CORE_CAPI_H */
