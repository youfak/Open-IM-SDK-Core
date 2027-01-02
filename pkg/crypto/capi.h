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
 * Attachment container (AGENTS.md section 16).
 *
 * The container is the STREAM chunked AEAD of e2ee-crypto-core/src/attachment.rs.
 * The key is supplied by the caller: the library never derives or stores it,
 * and it never appears in a status code or in an output buffer other than the
 * key buffer the caller asked for.
 *
 * When out_cap is too small, seal and open return E2EE_ERR_BUFFER_TOO_SMALL
 * (-2) and write the required length into *out_len, so a caller can size its
 * buffer with a first call that writes nothing. On every other failure open
 * wipes its output buffer and reports *out_len = 0, so a partially decrypted
 * attachment never survives a failed call.
 *
 * The container does not bind itself to a conversation, a sender or an
 * attachment: the caller must pass that binding as aad.
 */
int32_t e2ee_core_attachment_key_generate(uint8_t* out, size_t out_cap);

int32_t e2ee_core_attachment_seal(
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t plaintext_len,
    size_t chunk_size,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_attachment_open(
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

/*
 * Streaming attachment container (native only).
 *
 * A large object is sealed and opened in pieces, so a host never holds a
 * whole object in memory. Each stream lives behind an opaque integer handle
 * that is never reused. The output of a stream accumulates inside the handle
 * and is drained with e2ee_core_attachment_stream_take, so the caller never
 * has to predict the length of a piece.
 *
 * A handle that does not denote a stream of the requested kind, that was
 * already released, or whose encryptor or decryptor was already consumed,
 * returns E2EE_ERR_INVALID_HANDLE (-10) and touches nothing.
 *
 * An opener wipes every plaintext byte it still holds on any failure and on
 * release. A host that drains plaintext into a destination must therefore
 * write to a temporary destination and discard it when the stream fails.
 */
int32_t e2ee_core_attachment_sealer_new(
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    size_t chunk_size,
    uint64_t* out_handle);

int32_t e2ee_core_attachment_sealer_update(
    uint64_t handle,
    const uint8_t* data, size_t data_len);

int32_t e2ee_core_attachment_sealer_finish(uint64_t handle);

int32_t e2ee_core_attachment_opener_new(
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* header, size_t header_len,
    uint64_t* out_handle);

int32_t e2ee_core_attachment_opener_update(
    uint64_t handle,
    const uint8_t* data, size_t data_len);

int32_t e2ee_core_attachment_opener_finish(uint64_t handle);

int32_t e2ee_core_attachment_stream_take(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_attachment_stream_release(uint64_t handle);

/*
 * MLS (RFC 9420) groups (native only; not exported by the wasm32 module).
 *
 * A device lives behind a positive integer handle that is never reused. No
 * entry point exports a private key, a group secret or an exporter secret.
 *
 * Capacity contract: e2ee_core_mls_group_join, e2ee_core_mls_add_member,
 * e2ee_core_mls_remove_member and e2ee_core_mls_receive cannot be repeated,
 * so they check the caller's capacity before touching any state. A call that
 * returns E2EE_ERR_BUFFER_TOO_SMALL consumed nothing and may be retried with
 * the capacity e2ee_core_mls_limits reports.
 */
int32_t e2ee_core_mls_limits(
    size_t* out_max_plaintext,
    size_t* out_max_control,
    size_t* out_max_group_id,
    size_t* out_max_identity);

int32_t e2ee_core_mls_device_new(
    const uint8_t* identity, size_t identity_len,
    uint64_t* out_handle);

int32_t e2ee_core_mls_device_create_from_state(
    const uint8_t* state, size_t state_len,
    uint64_t* out_handle);

int32_t e2ee_core_mls_device_release(uint64_t handle);

int32_t e2ee_core_mls_state_export(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_signature_public_key(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_key_package_generate(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_key_package_identity(
    const uint8_t* key_package, size_t key_package_len,
    uint8_t* out_identity, size_t out_identity_cap, size_t* out_identity_len,
    uint8_t* out_signature_key, size_t out_signature_key_cap, size_t* out_signature_key_len);

int32_t e2ee_core_mls_group_create(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len);

int32_t e2ee_core_mls_group_join(
    uint64_t handle,
    const uint8_t* welcome, size_t welcome_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_add_member(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    const uint8_t* key_package, size_t key_package_len,
    uint8_t* out_commit, size_t out_commit_cap, size_t* out_commit_len,
    uint8_t* out_welcome, size_t out_welcome_cap, size_t* out_welcome_len);

int32_t e2ee_core_mls_remove_member(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    const uint8_t* identity, size_t identity_len,
    uint8_t* out_commit, size_t out_commit_cap, size_t* out_commit_len);

int32_t e2ee_core_mls_seal(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    const uint8_t* plaintext, size_t plaintext_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_receive(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    const uint8_t* message, size_t message_len,
    uint8_t* out_kind, uint64_t* out_epoch,
    uint8_t* out, size_t out_cap, size_t* out_len);

int32_t e2ee_core_mls_epoch(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    uint64_t* out_epoch);

int32_t e2ee_core_mls_member_count(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    size_t* out_count);

/*
 * Credential identities of the members currently in the group, encoded as a
 * big-endian uint32 count followed by, for every identity, a big-endian
 * uint32 length and that many bytes. The identities are sorted.
 *
 * Reading is a pure read: a call that returns E2EE_ERR_BUFFER_TOO_SMALL
 * reports the required length in *out_len, consumed nothing and may be
 * retried.
 */
int32_t e2ee_core_mls_member_identities(
    uint64_t handle,
    const uint8_t* group_id, size_t group_id_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

/*
 * Ids of the groups the device currently holds state for, encoded as a
 * big-endian uint32 count followed by, for every group id, a big-endian
 * uint32 length and that many bytes. The ids are sorted, and a device that
 * holds no group reports a count of zero.
 *
 * Reading is a pure read: a call that returns E2EE_ERR_BUFFER_TOO_SMALL
 * reports the required length in *out_len, consumed nothing and may be
 * retried. The bytes carry no key material.
 */
int32_t e2ee_core_mls_group_ids(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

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

/* Reports whether a session with the remote address already exists. The call
 * reads session state only: it never initiates a session, never archives an
 * existing one and never advances a ratchet. *out_exists receives 1 or 0 on
 * success and 0 on every failure. */
int32_t e2ee_core_signal_session_exists(
    uint64_t handle,
    const uint8_t* remote_account, size_t remote_account_len,
    uint32_t remote_device_id,
    uint8_t* out_exists);

/* Writes the identity public key and the device id carried by a pre-key
 * bundle blob. The blob is validated exactly as it is for session initiation.
 * On every failure nothing is written, *out_len is 0 and *out_device_id is 0. */
int32_t e2ee_core_signal_bundle_identity(
    const uint8_t* bundle, size_t bundle_len,
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t* out_device_id);

/* Recreates a device from a blob produced by e2ee_core_signal_state_export.
 * A blob bound to another account or device, of another version, truncated or
 * carrying trailing bytes returns E2EE_ERR_SIGNAL_INVALID_STATE (-26). A null
 * out_handle returns E2EE_ERR_NULL_POINTER before anything is loaded. */
int32_t e2ee_core_signal_device_create_from_state(
    const uint8_t* account, size_t account_len,
    uint32_t device_id,
    const uint8_t* state, size_t state_len,
    uint64_t* out_handle);

/* Encodes the whole protocol state of a device into out. The bytes contain the
 * identity private key, every session secret and every pre-key private
 * record; the caller must place them in protected storage and must never log
 * them.
 *
 * Exporting is a pure read: no ratchet, session or pre-key state is consumed,
 * so a call that reports E2EE_ERR_BUFFER_TOO_SMALL may be retried with a
 * larger buffer and produces the same bytes. On that failure *out_len receives
 * the required length, nothing is written and the caller's buffer is wiped. */
int32_t e2ee_core_signal_state_export(
    uint64_t handle,
    uint8_t* out, size_t out_cap, size_t* out_len);

#endif /* E2EE_CRYPTO_CORE_CAPI_H */
