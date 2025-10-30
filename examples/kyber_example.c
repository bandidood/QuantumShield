#include <quantumshield/kyber.h>
#include <stdio.h>
#include <string.h>

int main() {
    printf("=== QuantumShield Kyber KEM Example ===\n\n");
    
    // Generate keypair (using Kyber-768 / security level 3)
    printf("Generating Kyber-768 keypair...\n");
    qs_kyber_keypair_t keypair;
    int result = qs_kyber_keypair_generate(&keypair, QS_KYBER768_LEVEL);
    
    if (result != QS_SUCCESS) {
        fprintf(stderr, "Failed to generate keypair: %d\n", result);
        return 1;
    }
    
    printf("✓ Keypair generated successfully!\n");
    printf("  Public key size: %zu bytes\n", keypair.public_key_len);
    printf("  Secret key size: %zu bytes\n\n", keypair.secret_key_len);
    
    // Encapsulation (sender side)
    printf("Encapsulating shared secret...\n");
    size_t ct_size = qs_kyber_ciphertext_size(QS_KYBER768_LEVEL);
    uint8_t ciphertext[ct_size];
    uint8_t shared_secret_sender[QS_KYBER768_SHARED_SECRET_BYTES];
    
    result = qs_kyber_encapsulate(
        ciphertext,
        shared_secret_sender,
        keypair.public_key,
        keypair.public_key_len
    );
    
    if (result != QS_SUCCESS) {
        fprintf(stderr, "Failed to encapsulate: %d\n", result);
        qs_kyber_keypair_free(&keypair);
        return 1;
    }
    
    printf("✓ Encapsulation successful!\n");
    printf("  Ciphertext size: %zu bytes\n", ct_size);
    printf("  Shared secret (sender): ");
    for (int i = 0; i < 16; i++) {  // Print first 16 bytes
        printf("%02x", shared_secret_sender[i]);
    }
    printf("...\n\n");
    
    // Decapsulation (receiver side)
    printf("Decapsulating shared secret...\n");
    uint8_t shared_secret_receiver[QS_KYBER768_SHARED_SECRET_BYTES];
    
    result = qs_kyber_decapsulate(
        shared_secret_receiver,
        ciphertext,
        ct_size,
        keypair.secret_key,
        keypair.secret_key_len
    );
    
    if (result != QS_SUCCESS) {
        fprintf(stderr, "Failed to decapsulate: %d\n", result);
        qs_kyber_keypair_free(&keypair);
        return 1;
    }
    
    printf("✓ Decapsulation successful!\n");
    printf("  Shared secret (receiver): ");
    for (int i = 0; i < 16; i++) {  // Print first 16 bytes
        printf("%02x", shared_secret_receiver[i]);
    }
    printf("...\n\n");
    
    // Verify shared secrets match
    if (memcmp(shared_secret_sender, shared_secret_receiver, 
               QS_KYBER768_SHARED_SECRET_BYTES) == 0) {
        printf("✓ SUCCESS: Shared secrets match!\n");
        printf("  Both parties now have the same 32-byte shared secret.\n");
        printf("  This can be used to derive encryption keys.\n");
    } else {
        printf("✗ ERROR: Shared secrets don't match!\n");
        qs_kyber_keypair_free(&keypair);
        return 1;
    }
    
    // Cleanup
    qs_kyber_keypair_free(&keypair);
    
    printf("\n=== Example completed successfully ===\n");
    return 0;
}
