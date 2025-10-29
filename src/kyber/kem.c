#include "quantumshield/kyber.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

static const char* get_algorithm_name(int security_level) {
    switch (security_level) {
        case QS_KYBER512_LEVEL:
            return OQS_KEM_alg_ml_kem_512;
        case QS_KYBER768_LEVEL:
            return OQS_KEM_alg_ml_kem_768;
        case QS_KYBER1024_LEVEL:
            return OQS_KEM_alg_ml_kem_1024;
        default:
            return NULL;
    }
}

int qs_kyber_keypair_generate(qs_kyber_keypair_t *keypair, int security_level) {
    if (keypair == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    if (alg_name == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    OQS_KEM *kem = OQS_KEM_new(alg_name);
    if (kem == NULL) {
        return QS_ERROR_KEYGEN;
    }

    keypair->public_key_len = kem->length_public_key;
    keypair->secret_key_len = kem->length_secret_key;
    keypair->security_level = security_level;

    keypair->public_key = malloc(keypair->public_key_len);
    keypair->secret_key = malloc(keypair->secret_key_len);

    if (keypair->public_key == NULL || keypair->secret_key == NULL) {
        free(keypair->public_key);
        free(keypair->secret_key);
        OQS_KEM_free(kem);
        return QS_ERROR_MEMORY;
    }

    OQS_STATUS status = OQS_KEM_keypair(kem, keypair->public_key, keypair->secret_key);
    
    OQS_KEM_free(kem);

    if (status != OQS_SUCCESS) {
        qs_kyber_keypair_free(keypair);
        return QS_ERROR_KEYGEN;
    }

    return QS_SUCCESS;
}

int qs_kyber_encapsulate(
    uint8_t *ciphertext,
    uint8_t *shared_secret,
    const uint8_t *public_key,
    size_t public_key_len
) {
    if (ciphertext == NULL || shared_secret == NULL || public_key == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    // Determine security level from public key length
    int security_level;
    if (public_key_len == QS_KYBER512_PUBLIC_KEY_BYTES) {
        security_level = QS_KYBER512_LEVEL;
    } else if (public_key_len == QS_KYBER768_PUBLIC_KEY_BYTES) {
        security_level = QS_KYBER768_LEVEL;
    } else if (public_key_len == QS_KYBER1024_PUBLIC_KEY_BYTES) {
        security_level = QS_KYBER1024_LEVEL;
    } else {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    OQS_KEM *kem = OQS_KEM_new(alg_name);
    if (kem == NULL) {
        return QS_ERROR_ENCAPS;
    }

    OQS_STATUS status = OQS_KEM_encaps(kem, ciphertext, shared_secret, public_key);
    
    OQS_KEM_free(kem);

    return (status == OQS_SUCCESS) ? QS_SUCCESS : QS_ERROR_ENCAPS;
}

int qs_kyber_decapsulate(
    uint8_t *shared_secret,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *secret_key,
    size_t secret_key_len
) {
    if (shared_secret == NULL || ciphertext == NULL || secret_key == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    // Determine security level from secret key length
    int security_level;
    if (secret_key_len == QS_KYBER512_SECRET_KEY_BYTES) {
        security_level = QS_KYBER512_LEVEL;
    } else if (secret_key_len == QS_KYBER768_SECRET_KEY_BYTES) {
        security_level = QS_KYBER768_LEVEL;
    } else if (secret_key_len == QS_KYBER1024_SECRET_KEY_BYTES) {
        security_level = QS_KYBER1024_LEVEL;
    } else {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    OQS_KEM *kem = OQS_KEM_new(alg_name);
    if (kem == NULL) {
        return QS_ERROR_DECAPS;
    }

    OQS_STATUS status = OQS_KEM_decaps(kem, shared_secret, ciphertext, secret_key);
    
    OQS_KEM_free(kem);

    return (status == OQS_SUCCESS) ? QS_SUCCESS : QS_ERROR_DECAPS;
}

void qs_kyber_keypair_free(qs_kyber_keypair_t *keypair) {
    if (keypair != NULL) {
        if (keypair->secret_key != NULL) {
            // Securely zero memory before freeing
            memset(keypair->secret_key, 0, keypair->secret_key_len);
            free(keypair->secret_key);
            keypair->secret_key = NULL;
        }
        if (keypair->public_key != NULL) {
            free(keypair->public_key);
            keypair->public_key = NULL;
        }
        keypair->public_key_len = 0;
        keypair->secret_key_len = 0;
    }
}

size_t qs_kyber_public_key_size(int security_level) {
    switch (security_level) {
        case QS_KYBER512_LEVEL:
            return QS_KYBER512_PUBLIC_KEY_BYTES;
        case QS_KYBER768_LEVEL:
            return QS_KYBER768_PUBLIC_KEY_BYTES;
        case QS_KYBER1024_LEVEL:
            return QS_KYBER1024_PUBLIC_KEY_BYTES;
        default:
            return 0;
    }
}

size_t qs_kyber_secret_key_size(int security_level) {
    switch (security_level) {
        case QS_KYBER512_LEVEL:
            return QS_KYBER512_SECRET_KEY_BYTES;
        case QS_KYBER768_LEVEL:
            return QS_KYBER768_SECRET_KEY_BYTES;
        case QS_KYBER1024_LEVEL:
            return QS_KYBER1024_SECRET_KEY_BYTES;
        default:
            return 0;
    }
}

size_t qs_kyber_ciphertext_size(int security_level) {
    switch (security_level) {
        case QS_KYBER512_LEVEL:
            return QS_KYBER512_CIPHERTEXT_BYTES;
        case QS_KYBER768_LEVEL:
            return QS_KYBER768_CIPHERTEXT_BYTES;
        case QS_KYBER1024_LEVEL:
            return QS_KYBER1024_CIPHERTEXT_BYTES;
        default:
            return 0;
    }
}
