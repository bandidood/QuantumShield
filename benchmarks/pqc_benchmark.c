#include <quantumshield/kyber.h>
#include <quantumshield/dilithium.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#define GET_TIME(t) QueryPerformanceCounter(&t)
#define TIME_DIFF_MS(start, end) \
    ((double)(end.QuadPart - start.QuadPart) * 1000.0 / freq.QuadPart)
typedef LARGE_INTEGER timer_t;
#else
#include <sys/time.h>
#define GET_TIME(t) gettimeofday(&t, NULL)
#define TIME_DIFF_MS(start, end) \
    (((end.tv_sec - start.tv_sec) * 1000.0) + ((end.tv_usec - start.tv_usec) / 1000.0))
typedef struct timeval timer_t;
#endif

#define ITERATIONS 1000
#define WARMUP_ITERATIONS 10

void print_banner(const char *title) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║ %-56s ║\n", title);
    printf("╚══════════════════════════════════════════════════════════╝\n");
}

void print_result(const char *operation, const char *variant, double avg_ms, int iterations) {
    printf("  %-30s %-15s %8.3f ms (%d ops)\n", operation, variant, avg_ms, iterations);
}

// Kyber benchmarks
void benchmark_kyber(int security_level, const char *variant_name) {
    timer_t start, end;
    double total_time;
    
#ifdef _WIN32
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
#endif
    
    printf("\n%s Benchmarks:\n", variant_name);
    printf("─────────────────────────────────────────────────────────────\n");
    
    // Warmup
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        qs_kyber_keypair_t keypair;
        qs_kyber_keypair_generate(&keypair, security_level);
        qs_kyber_keypair_free(&keypair);
    }
    
    // Benchmark key generation
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        qs_kyber_keypair_t keypair;
        
        GET_TIME(start);
        qs_kyber_keypair_generate(&keypair, security_level);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
        qs_kyber_keypair_free(&keypair);
    }
    print_result("Key Generation", "", total_time / ITERATIONS, ITERATIONS);
    
    // Generate a keypair for encaps/decaps benchmarks
    qs_kyber_keypair_t keypair;
    qs_kyber_keypair_generate(&keypair, security_level);
    
    size_t ct_size = qs_kyber_ciphertext_size(security_level);
    uint8_t *ciphertext = malloc(ct_size);
    uint8_t shared_secret[32];
    
    // Benchmark encapsulation
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        GET_TIME(start);
        qs_kyber_encapsulate(ciphertext, shared_secret, 
                            keypair.public_key, keypair.public_key_len);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
    }
    print_result("Encapsulation", "", total_time / ITERATIONS, ITERATIONS);
    
    // Benchmark decapsulation
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        GET_TIME(start);
        qs_kyber_decapsulate(shared_secret, ciphertext, ct_size,
                            keypair.secret_key, keypair.secret_key_len);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
    }
    print_result("Decapsulation", "", total_time / ITERATIONS, ITERATIONS);
    
    // Key sizes
    printf("\nKey Sizes:\n");
    printf("  Public key:   %zu bytes\n", keypair.public_key_len);
    printf("  Secret key:   %zu bytes\n", keypair.secret_key_len);
    printf("  Ciphertext:   %zu bytes\n", ct_size);
    printf("  Shared secret: 32 bytes\n");
    
    free(ciphertext);
    qs_kyber_keypair_free(&keypair);
}

// Dilithium benchmarks
void benchmark_dilithium(int security_level, const char *variant_name) {
    timer_t start, end;
    double total_time;
    
#ifdef _WIN32
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
#endif
    
    printf("\n%s Benchmarks:\n", variant_name);
    printf("─────────────────────────────────────────────────────────────\n");
    
    // Warmup
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        qs_dilithium_keypair_t keypair;
        qs_dilithium_keypair_generate(&keypair, security_level);
        qs_dilithium_keypair_free(&keypair);
    }
    
    // Benchmark key generation
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        qs_dilithium_keypair_t keypair;
        
        GET_TIME(start);
        qs_dilithium_keypair_generate(&keypair, security_level);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
        qs_dilithium_keypair_free(&keypair);
    }
    print_result("Key Generation", "", total_time / ITERATIONS, ITERATIONS);
    
    // Generate a keypair for sign/verify benchmarks
    qs_dilithium_keypair_t keypair;
    qs_dilithium_keypair_generate(&keypair, security_level);
    
    const uint8_t *message = (const uint8_t *)"Benchmark message for Dilithium signature";
    size_t message_len = strlen((const char *)message);
    
    // Benchmark signing
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        qs_dilithium_signature_t signature;
        
        GET_TIME(start);
        qs_dilithium_sign(&signature, message, message_len,
                         keypair.secret_key, keypair.secret_key_len);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
        qs_dilithium_signature_free(&signature);
    }
    print_result("Signing", "", total_time / ITERATIONS, ITERATIONS);
    
    // Generate signature for verification benchmark
    qs_dilithium_signature_t signature;
    qs_dilithium_sign(&signature, message, message_len,
                     keypair.secret_key, keypair.secret_key_len);
    
    // Benchmark verification
    total_time = 0.0;
    for (int i = 0; i < ITERATIONS; i++) {
        GET_TIME(start);
        qs_dilithium_verify(message, message_len,
                           signature.signature, signature.signature_len,
                           keypair.public_key, keypair.public_key_len);
        GET_TIME(end);
        
        total_time += TIME_DIFF_MS(start, end);
    }
    print_result("Verification", "", total_time / ITERATIONS, ITERATIONS);
    
    // Key sizes
    printf("\nKey & Signature Sizes:\n");
    printf("  Public key: %zu bytes\n", keypair.public_key_len);
    printf("  Secret key: %zu bytes\n", keypair.secret_key_len);
    printf("  Signature:  %zu bytes\n", signature.signature_len);
    
    qs_dilithium_signature_free(&signature);
    qs_dilithium_keypair_free(&keypair);
}

int main() {
    print_banner("QuantumShield Performance Benchmarks");
    
    printf("\nRunning %d iterations per operation (after %d warmup iterations)\n", 
           ITERATIONS, WARMUP_ITERATIONS);
    
#ifdef _WIN32
    printf("Platform: Windows\n");
#else
    printf("Platform: Unix/Linux\n");
#endif
    
    // Kyber benchmarks
    print_banner("CRYSTALS-Kyber (ML-KEM) Benchmarks");
    benchmark_kyber(QS_KYBER512_LEVEL, "Kyber-512 (Level 1)");
    benchmark_kyber(QS_KYBER768_LEVEL, "Kyber-768 (Level 3)");
    benchmark_kyber(QS_KYBER1024_LEVEL, "Kyber-1024 (Level 5)");
    
    // Dilithium benchmarks
    print_banner("CRYSTALS-Dilithium (ML-DSA) Benchmarks");
    benchmark_dilithium(QS_DILITHIUM2_LEVEL, "Dilithium2 (Level 2)");
    benchmark_dilithium(QS_DILITHIUM3_LEVEL, "Dilithium3 (Level 3)");
    benchmark_dilithium(QS_DILITHIUM5_LEVEL, "Dilithium5 (Level 5)");
    
    printf("\n");
    print_banner("Benchmarks Complete");
    printf("\nNote: Performance may vary based on:\n");
    printf("  - CPU architecture and frequency\n");
    printf("  - Available CPU instructions (AVX2, etc.)\n");
    printf("  - Compiler optimizations\n");
    printf("  - System load and thermal throttling\n");
    
    return 0;
}
