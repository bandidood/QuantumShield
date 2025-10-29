#include "quantumshield/dilithium.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

static const char* get_algorithm_name(int security_level) {
    switch (security_level) {
        case QS_DILITHIUM2_LEVEL:
            return OQS_SIG_alg_ml_dsa_44;
        case QS_DILITHIUM3_LEVEL:
            return OQS_SIG_alg_ml_dsa_65;
        case QS_DILITHIUM5_LEVEL:
            return OQS_SIG_alg_ml_dsa_87;
        default:
            return NULL;
    }
}

int qs_dilithium_keypair_generate(qs_dilithium_keypair_t *keypair, int security_level) {
    if (keypair == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    if (alg_name == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    OQS_SIG *sig = OQS_SIG_new(alg_name);
    if (sig == NULL) {
        return QS_ERROR_KEYGEN;
    }

    keypair->public_key_len = sig->length_public_key;
    keypair->secret_key_len = sig->length_secret_key;
    keypair->security_level = security_level;

    keypair->public_key = malloc(keypair->public_key_len);
    keypair->secret_key = malloc(keypair->secret_key_len);

    if (keypair->public_key == NULL || keypair->secret_key == NULL) {
        free(keypair->public_key);
        free(keypair->secret_key);
        OQS_SIG_free(sig);
        return QS_ERROR_MEMORY;
    }

    OQS_STATUS status = OQS_SIG_keypair(sig, keypair->public_key, keypair->secret_key);
    
    OQS_SIG_free(sig);

    if (status != OQS_SUCCESS) {
        qs_dilithium_keypair_free(keypair);
        return QS_ERROR_KEYGEN;
    }

    return QS_SUCCESS;
}

int qs_dilithium_sign(
    qs_dilithium_signature_t *signature,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *secret_key,
    size_t secret_key_len
) {
    if (signature == NULL || message == NULL || secret_key == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    // Determine security level from secret key length
    int security_level;
    if (secret_key_len == QS_DILITHIUM2_SECRET_KEY_BYTES) {
        security_level = QS_DILITHIUM2_LEVEL;
    } else if (secret_key_len == QS_DILITHIUM3_SECRET_KEY_BYTES) {
        security_level = QS_DILITHIUM3_LEVEL;
    } else if (secret_key_len == QS_DILITHIUM5_SECRET_KEY_BYTES) {
        security_level = QS_DILITHIUM5_LEVEL;
    } else {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    OQS_SIG *sig = OQS_SIG_new(alg_name);
    if (sig == NULL) {
        return QS_ERROR_SIGN;
    }

    signature->signature_len = sig->length_signature;
    signature->signature = malloc(signature->signature_len);

    if (signature->signature == NULL) {
        OQS_SIG_free(sig);
        return QS_ERROR_MEMORY;
    }

    OQS_STATUS status = OQS_SIG_sign(
        sig,
        signature->signature,
        &signature->signature_len,
        message,
        message_len,
        secret_key
    );
    
    OQS_SIG_free(sig);

    if (status != OQS_SUCCESS) {
        qs_dilithium_signature_free(signature);
        return QS_ERROR_SIGN;
    }

    return QS_SUCCESS;
}

int qs_dilithium_verify(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *public_key,
    size_t public_key_len
) {
    if (message == NULL || signature == NULL || public_key == NULL) {
        return QS_ERROR_INVALID_ARG;
    }

    // Determine security level from public key length
    int security_level;
    if (public_key_len == QS_DILITHIUM2_PUBLIC_KEY_BYTES) {
        security_level = QS_DILITHIUM2_LEVEL;
    } else if (public_key_len == QS_DILITHIUM3_PUBLIC_KEY_BYTES) {
        security_level = QS_DILITHIUM3_LEVEL;
    } else if (public_key_len == QS_DILITHIUM5_PUBLIC_KEY_BYTES) {
        security_level = QS_DILITHIUM5_LEVEL;
    } else {
        return QS_ERROR_INVALID_ARG;
    }

    const char *alg_name = get_algorithm_name(security_level);
    OQS_SIG *sig = OQS_SIG_new(alg_name);
    if (sig == NULL) {
        return QS_ERROR_VERIFY;
    }

    OQS_STATUS status = OQS_SIG_verify(
        sig,
        message,
        message_len,
        signature,
        signature_len,
        public_key
    );
    
    OQS_SIG_free(sig);

    return (status == OQS_SUCCESS) ? QS_SUCCESS : QS_ERROR_VERIFY;
}

void qs_dilithium_keypair_free(qs_dilithium_keypair_t *keypair) {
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

void qs_dilithium_signature_free(qs_dilithium_signature_t *signature) {
    if (signature != NULL && signature->signature != NULL) {
        free(signature->signature);
        signature->signature = NULL;
        signature->signature_len = 0;
    }
}

size_t qs_dilithium_public_key_size(int security_level) {
    switch (security_level) {
        case QS_DILITHIUM2_LEVEL:
            return QS_DILITHIUM2_PUBLIC_KEY_BYTES;
        case QS_DILITHIUM3_LEVEL:
            return QS_DILITHIUM3_PUBLIC_KEY_BYTES;
        case QS_DILITHIUM5_LEVEL:
            return QS_DILITHIUM5_PUBLIC_KEY_BYTES;
        default:
            return 0;
    }
}

size_t qs_dilithium_secret_key_size(int security_level) {
    switch (security_level) {
        case QS_DILITHIUM2_LEVEL:
            return QS_DILITHIUM2_SECRET_KEY_BYTES;
        case QS_DILITHIUM3_LEVEL:
            return QS_DILITHIUM3_SECRET_KEY_BYTES;
        case QS_DILITHIUM5_LEVEL:
            return QS_DILITHIUM5_SECRET_KEY_BYTES;
        default:
            return 0;
    }
}

size_t qs_dilithium_signature_size(int security_level) {
    switch (security_level) {
        case QS_DILITHIUM2_LEVEL:
            return QS_DILITHIUM2_SIGNATURE_BYTES;
        case QS_DILITHIUM3_LEVEL:
            return QS_DILITHIUM3_SIGNATURE_BYTES;
        case QS_DILITHIUM5_LEVEL:
            return QS_DILITHIUM5_SIGNATURE_BYTES;
        default:
            return 0;
    }
}
