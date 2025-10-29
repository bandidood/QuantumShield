#ifndef QUANTUMSHIELD_DILITHIUM_H
#define QUANTUMSHIELD_DILITHIUM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// CRYSTALS-Dilithium (ML-DSA) - FIPS 204 Standard
// Post-quantum digital signature algorithm

// Security levels
#define QS_DILITHIUM2_LEVEL  2
#define QS_DILITHIUM3_LEVEL  3
#define QS_DILITHIUM5_LEVEL  5

// Key and signature sizes for Dilithium2
#define QS_DILITHIUM2_PUBLIC_KEY_BYTES  1312
#define QS_DILITHIUM2_SECRET_KEY_BYTES  2528
#define QS_DILITHIUM2_SIGNATURE_BYTES   2420

// Key and signature sizes for Dilithium3
#define QS_DILITHIUM3_PUBLIC_KEY_BYTES  1952
#define QS_DILITHIUM3_SECRET_KEY_BYTES  4000
#define QS_DILITHIUM3_SIGNATURE_BYTES   3293

// Key and signature sizes for Dilithium5
#define QS_DILITHIUM5_PUBLIC_KEY_BYTES  2592
#define QS_DILITHIUM5_SECRET_KEY_BYTES  4864
#define QS_DILITHIUM5_SIGNATURE_BYTES   4595

// Error codes (reusing from kyber.h for consistency)
#define QS_SUCCESS           0
#define QS_ERROR_INVALID_ARG -1
#define QS_ERROR_KEYGEN      -2
#define QS_ERROR_SIGN        -3
#define QS_ERROR_VERIFY      -4
#define QS_ERROR_MEMORY      -5

/**
 * @brief Dilithium key pair structure
 */
typedef struct {
    uint8_t *public_key;
    uint8_t *secret_key;
    size_t public_key_len;
    size_t secret_key_len;
    int security_level;
} qs_dilithium_keypair_t;

/**
 * @brief Dilithium signature structure
 */
typedef struct {
    uint8_t *signature;
    size_t signature_len;
} qs_dilithium_signature_t;

/**
 * @brief Generate a Dilithium key pair
 * 
 * @param keypair Pointer to keypair structure
 * @param security_level Security level (2, 3, or 5)
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_dilithium_keypair_generate(qs_dilithium_keypair_t *keypair, int security_level);

/**
 * @brief Sign a message using Dilithium
 * 
 * @param signature Pointer to signature structure (allocated by function)
 * @param message Message to sign
 * @param message_len Length of message
 * @param secret_key Secret key bytes
 * @param secret_key_len Length of secret key
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_dilithium_sign(
    qs_dilithium_signature_t *signature,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *secret_key,
    size_t secret_key_len
);

/**
 * @brief Verify a Dilithium signature
 * 
 * @param message Message that was signed
 * @param message_len Length of message
 * @param signature Signature bytes
 * @param signature_len Length of signature
 * @param public_key Public key bytes
 * @param public_key_len Length of public key
 * @return QS_SUCCESS if signature is valid, QS_ERROR_VERIFY otherwise
 */
int qs_dilithium_verify(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *public_key,
    size_t public_key_len
);

/**
 * @brief Free resources allocated for keypair
 * 
 * @param keypair Pointer to keypair structure
 */
void qs_dilithium_keypair_free(qs_dilithium_keypair_t *keypair);

/**
 * @brief Free resources allocated for signature
 * 
 * @param signature Pointer to signature structure
 */
void qs_dilithium_signature_free(qs_dilithium_signature_t *signature);

/**
 * @brief Get the size of public key for given security level
 * 
 * @param security_level Security level (2, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_dilithium_public_key_size(int security_level);

/**
 * @brief Get the size of secret key for given security level
 * 
 * @param security_level Security level (2, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_dilithium_secret_key_size(int security_level);

/**
 * @brief Get the size of signature for given security level
 * 
 * @param security_level Security level (2, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_dilithium_signature_size(int security_level);

#ifdef __cplusplus
}
#endif

#endif // QUANTUMSHIELD_DILITHIUM_H
