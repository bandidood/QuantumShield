#include <quantumshield/dilithium.h>
#include <stdio.h>
#include <string.h>

int main() {
    printf("=== QuantumShield Dilithium Signature Example ===\n\n");
    
    // Generate keypair (using Dilithium3 / security level 3)
    printf("Generating Dilithium3 keypair...\n");
    qs_dilithium_keypair_t keypair;
    int result = qs_dilithium_keypair_generate(&keypair, QS_DILITHIUM3_LEVEL);
    
    if (result != QS_SUCCESS) {
        fprintf(stderr, "Failed to generate keypair: %d\n", result);
        return 1;
    }
    
    printf("✓ Keypair generated successfully!\n");
    printf("  Public key size: %zu bytes\n", keypair.public_key_len);
    printf("  Secret key size: %zu bytes\n\n", keypair.secret_key_len);
    
    // Message to sign
    const char *message_str = "This is a quantum-safe signed message!";
    const uint8_t *message = (const uint8_t *)message_str;
    size_t message_len = strlen(message_str);
    
    printf("Signing message: \"%s\"\n", message_str);
    printf("  Message length: %zu bytes\n\n", message_len);
    
    // Sign the message
    printf("Creating digital signature...\n");
    qs_dilithium_signature_t signature;
    result = qs_dilithium_sign(
        &signature,
        message,
        message_len,
        keypair.secret_key,
        keypair.secret_key_len
    );
    
    if (result != QS_SUCCESS) {
        fprintf(stderr, "Failed to sign message: %d\n", result);
        qs_dilithium_keypair_free(&keypair);
        return 1;
    }
    
    printf("✓ Signature created successfully!\n");
    printf("  Signature size: %zu bytes\n", signature.signature_len);
    printf("  Signature (first 32 bytes): ");
    for (int i = 0; i < 32 && i < signature.signature_len; i++) {
        printf("%02x", signature.signature[i]);
    }
    printf("...\n\n");
    
    // Verify the signature
    printf("Verifying signature...\n");
    result = qs_dilithium_verify(
        message,
        message_len,
        signature.signature,
        signature.signature_len,
        keypair.public_key,
        keypair.public_key_len
    );
    
    if (result == QS_SUCCESS) {
        printf("✓ SUCCESS: Signature is VALID!\n");
        printf("  The message is authentic and has not been tampered with.\n");
    } else {
        printf("✗ ERROR: Signature is INVALID!\n");
        qs_dilithium_signature_free(&signature);
        qs_dilithium_keypair_free(&keypair);
        return 1;
    }
    
    // Test with tampered message
    printf("\nTesting with tampered message...\n");
    const char *tampered_str = "This is a TAMPERED quantum-safe message!";
    const uint8_t *tampered_message = (const uint8_t *)tampered_str;
    size_t tampered_len = strlen(tampered_str);
    
    result = qs_dilithium_verify(
        tampered_message,
        tampered_len,
        signature.signature,
        signature.signature_len,
        keypair.public_key,
        keypair.public_key_len
    );
    
    if (result != QS_SUCCESS) {
        printf("✓ Correctly rejected tampered message!\n");
        printf("  Signature verification failed as expected.\n");
    } else {
        printf("✗ ERROR: Tampered message was accepted!\n");
        qs_dilithium_signature_free(&signature);
        qs_dilithium_keypair_free(&keypair);
        return 1;
    }
    
    // Cleanup
    qs_dilithium_signature_free(&signature);
    qs_dilithium_keypair_free(&keypair);
    
    printf("\n=== Example completed successfully ===\n");
    return 0;
}
