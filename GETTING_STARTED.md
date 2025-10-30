# Getting Started with QuantumShield

## Prerequisites

Before building QuantumShield, ensure you have the following installed:

### Required
- **CMake** 3.15 or higher
- **C11 compatible compiler** (GCC, Clang, MSVC)
- **liboqs** (Open Quantum Safe library)
  ```bash
  # Linux/macOS
  git clone https://github.com/open-quantum-safe/liboqs.git
  cd liboqs
  mkdir build && cd build
  cmake -DCMAKE_INSTALL_PREFIX=/usr/local ..
  make && sudo make install
  
  # Windows - download prebuilt binaries or build from source
  ```

### Optional
- **Python 3.7+** (for Python bindings)
- **Rust** (for Rust bindings)
- **OpenSSL 3.0+** (for TLS integration module)

## Building from Source

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/quantumshield.git
cd quantumshield
```

### 2. Build C/C++ Library
```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .
sudo cmake --install .  # Optional: install system-wide
```

### 3. Install Python Package (Optional)
```bash
# After building C library
cd ..
pip install -e .
# Or with development dependencies
pip install -e .[dev]
```

### 4. Build Rust Library (Optional)
```bash
cargo build --release
```

## Quick Start Examples

### Python Usage

```python
from quantumshield import KyberKEM, DilithiumSignature, KyberSecurityLevel, DilithiumSecurityLevel

# Key Encapsulation (Kyber)
kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
public_key, secret_key = kem.generate_keypair()

# Sender encapsulates
ciphertext, shared_secret_sender = kem.encapsulate(public_key)

# Receiver decapsulates
shared_secret_receiver = kem.decapsulate(ciphertext, secret_key)

assert shared_secret_sender == shared_secret_receiver

# Digital Signatures (Dilithium)
sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
pk, sk = sig.generate_keypair()

message = b"Quantum-safe message"
signature = sig.sign(message, sk)

is_valid = sig.verify(message, signature, pk)
print(f"Signature valid: {is_valid}")
```

### C Usage

```c
#include <quantumshield/kyber.h>
#include <quantumshield/dilithium.h>

int main() {
    // Generate Kyber keypair
    qs_kyber_keypair_t keypair;
    qs_kyber_keypair_generate(&keypair, QS_KYBER768_LEVEL);
    
    // Encapsulate
    size_t ct_size = qs_kyber_ciphertext_size(QS_KYBER768_LEVEL);
    uint8_t ciphertext[ct_size];
    uint8_t shared_secret[32];
    
    qs_kyber_encapsulate(ciphertext, shared_secret, 
                         keypair.public_key, keypair.public_key_len);
    
    // Decapsulate
    uint8_t recovered_secret[32];
    qs_kyber_decapsulate(recovered_secret, ciphertext, ct_size,
                         keypair.secret_key, keypair.secret_key_len);
    
    // Cleanup
    qs_kyber_keypair_free(&keypair);
    
    return 0;
}
```

## Running Examples

### C Examples
```bash
cd build
./examples/kyber_example
./examples/dilithium_example
```

### Python Examples
```bash
python examples/python_example.py
```

## Running Tests

### Python Tests
```bash
# All tests
pytest tests/ -v

# Specific test file
pytest tests/unit/test_kyber.py -v

# With coverage
pytest tests/ --cov=quantumshield --cov-report=xml
```

### C/C++ Tests (if available)
```bash
cd build
ctest --output-on-failure
```

## Running Benchmarks

### C Benchmarks
```bash
cd build
./benchmarks/pqc_benchmark
```

Expected output:
```
╔══════════════════════════════════════════════════════════╗
║ QuantumShield Performance Benchmarks                    ║
╚══════════════════════════════════════════════════════════╝

Running 1000 iterations per operation (after 10 warmup iterations)

Kyber-768 (Level 3) Benchmarks:
─────────────────────────────────────────────────────────────
  Key Generation                                0.025 ms (1000 ops)
  Encapsulation                                 0.031 ms (1000 ops)
  Decapsulation                                 0.033 ms (1000 ops)
```

## Security Levels

Choose the appropriate security level based on your requirements:

| Algorithm | Level | Classical | Quantum | Recommended For |
|-----------|-------|-----------|---------|-----------------|
| Kyber-512 | 1 | 128-bit | 64-bit | IoT, embedded systems |
| Kyber-768 | 3 | 192-bit | 96-bit | General use (recommended) |
| Kyber-1024 | 5 | 256-bit | 128-bit | High security, government |
| Dilithium2 | 2 | 128-bit | 64-bit | Lightweight signing |
| Dilithium3 | 3 | 192-bit | 96-bit | General use (recommended) |
| Dilithium5 | 5 | 256-bit | 128-bit | High security, government |

## Common Issues

### Issue: "Could not find liboqs"
**Solution**: Make sure liboqs is installed and CMake can find it:
```bash
export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig:$PKG_CONFIG_PATH
# Or specify manually:
cmake .. -DLIBOQS_INCLUDE_DIR=/path/to/liboqs/include \
         -DLIBOQS_LIBRARY=/path/to/liboqs/lib/liboqs.so
```

### Issue: Python ImportError
**Solution**: Make sure the C library is built before installing Python package:
```bash
mkdir build && cd build
cmake .. && cmake --build .
cd ..
pip install -e .
```

### Issue: Windows build fails
**Solution**: Use Visual Studio's Developer Command Prompt and specify the generator:
```bash
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
```

## Next Steps

- Read the [API Documentation](docs/api/)
- Check out [Security Guidelines](docs/SECURITY.md)
- Review [NIST Compliance](docs/NIST_COMPLIANCE.md)
- Explore more [Examples](examples/)
- Run [Benchmarks](docs/BENCHMARKS.md)

## Getting Help

- **Issues**: https://github.com/yourusername/quantumshield/issues
- **Discussions**: https://github.com/yourusername/quantumshield/discussions
- **Email**: contact@quantumshield.dev

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to QuantumShield.

## License

QuantumShield is released under the MIT License. See [LICENSE](LICENSE) for details.
