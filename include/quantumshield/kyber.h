#ifndef QUANTUMSHIELD_KYBER_H
#define QUANTUMSHIELD_KYBER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// CRYSTALS-Kyber (ML-KEM) - FIPS 203 Standard
// Post-quantum key encapsulation mechanism

// Security levels
#define QS_KYBER512_LEVEL   1
#define QS_KYBER768_LEVEL   3
#define QS_KYBER1024_LEVEL  5

// Key and ciphertext sizes for Kyber-512
#define QS_KYBER512_PUBLIC_KEY_BYTES    800
#define QS_KYBER512_SECRET_KEY_BYTES    1632
#define QS_KYBER512_CIPHERTEXT_BYTES    768
#define QS_KYBER512_SHARED_SECRET_BYTES 32

// Key and ciphertext sizes for Kyber-768
#define QS_KYBER768_PUBLIC_KEY_BYTES    1184
#define QS_KYBER768_SECRET_KEY_BYTES    2400
#define QS_KYBER768_CIPHERTEXT_BYTES    1088
#define QS_KYBER768_SHARED_SECRET_BYTES 32

// Key and ciphertext sizes for Kyber-1024
#define QS_KYBER1024_PUBLIC_KEY_BYTES    1568
#define QS_KYBER1024_SECRET_KEY_BYTES    3168
#define QS_KYBER1024_CIPHERTEXT_BYTES    1568
#define QS_KYBER1024_SHARED_SECRET_BYTES 32

// Error codes
#define QS_SUCCESS           0
#define QS_ERROR_INVALID_ARG -1
#define QS_ERROR_KEYGEN      -2
#define QS_ERROR_ENCAPS      -3
#define QS_ERROR_DECAPS      -4
#define QS_ERROR_MEMORY      -5

/**
 * @brief Kyber key pair structure
 */
typedef struct {
    uint8_t *public_key;
    uint8_t *secret_key;
    size_t public_key_len;
    size_t secret_key_len;
    int security_level;
} qs_kyber_keypair_t;

/**
 * @brief Generate a Kyber key pair
 * 
 * @param keypair Pointer to keypair structure
 * @param security_level Security level (1, 3, or 5)
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_kyber_keypair_generate(qs_kyber_keypair_t *keypair, int security_level);

/**
 * @brief Encapsulate a shared secret using public key
 * 
 * @param ciphertext Output buffer for ciphertext
 * @param shared_secret Output buffer for shared secret
 * @param public_key Public key bytes
 * @param public_key_len Length of public key
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_kyber_encapsulate(
    uint8_t *ciphertext,
    uint8_t *shared_secret,
    const uint8_t *public_key,
    size_t public_key_len
);

/**
 * @brief Decapsulate shared secret using secret key
 * 
 * @param shared_secret Output buffer for shared secret
 * @param ciphertext Ciphertext bytes
 * @param ciphertext_len Length of ciphertext
 * @param secret_key Secret key bytes
 * @param secret_key_len Length of secret key
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_kyber_decapsulate(
    uint8_t *shared_secret,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *secret_key,
    size_t secret_key_len
);

/**
 * @brief Free resources allocated for keypair
 * 
 * @param keypair Pointer to keypair structure
 */
void qs_kyber_keypair_free(qs_kyber_keypair_t *keypair);

/**
 * @brief Get the size of public key for given security level
 * 
 * @param security_level Security level (1, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_kyber_public_key_size(int security_level);

/**
 * @brief Get the size of secret key for given security level
 * 
 * @param security_level Security level (1, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_kyber_secret_key_size(int security_level);

/**
 * @brief Get the size of ciphertext for given security level
 * 
 * @param security_level Security level (1, 3, or 5)
 * @return Size in bytes, or 0 on error
 */
size_t qs_kyber_ciphertext_size(int security_level);

#ifdef __cplusplus
}
#endif

#endif // QUANTUMSHIELD_KYBER_H
