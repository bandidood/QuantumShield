# WARP.md

This file provides guidance to WARP (warp.dev) when working with code in this repository.

## Project Overview

QuantumShield is a post-quantum cryptography library implementing NIST-standardized algorithms (FIPS 203, 204, 205) to protect against quantum computer attacks. It's a multi-language project with C/C++ core implementations, Rust bindings, and Python wrappers.

**Core Algorithms:**
- CRYSTALS-Kyber (ML-KEM): Key encapsulation mechanism
- CRYSTALS-Dilithium (ML-DSA): Digital signatures

**Dependencies:**
- liboqs (Open Quantum Safe library) - must be installed
- OpenSSL 3.0+
- CMake 3.15+

## Architecture

### Multi-Language Structure

This project has three parallel build systems that must be kept in sync:

1. **C/C++ Core** (CMake):
   - `src/kyber/` - Kyber KEM implementation
   - `src/dilithium/` - Dilithium signature implementation
   - `src/tls/` - OpenSSL/TLS integration (separate optional module)
   - `include/quantumshield/*.h` - Public C API headers

2. **Rust Bindings** (Cargo):
   - Provides safe Rust wrappers around C core or native Rust implementations
   - Uses FFI via `libc` and `bindgen` for C interop
   - Located in Rust crate structure (lib.rs, build.rs)

3. **Python Package** (setuptools):
   - `python/quantumshield/` - Python module with CFFI bindings
   - Wraps C library for Python consumers

### Key Design Patterns

- **Security-first design**: All key material uses `zeroize` feature for secure memory cleanup
- **Separation of concerns**: TLS integration is a separate optional module (`quantumshield_tls`)
- **Multi-level security**: Supports three security levels (1, 3, 5) corresponding to 128/192/256-bit classical security
- **Constant-time operations**: Critical for side-channel attack resistance in production

## Common Commands

### Building

```bash
# C/C++ library
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_BENCHMARKS=ON
cmake --build .
sudo cmake --install .

# Rust (from project root)
cargo build --release

# Python package
pip install -e .
pip install -e .[dev]  # with development dependencies
```

### Testing

```bash
# C/C++ tests (from build directory)
ctest --output-on-failure
ctest -R kyber  # Run only Kyber tests
ctest -R dilithium  # Run only Dilithium tests

# Rust tests
cargo test
cargo test --release  # With optimizations

# Python tests
pytest tests/ -v
pytest tests/ -v --cov=quantumshield --cov-report=xml  # With coverage
pytest tests/unit/test_kyber.py  # Single test file
```

### Benchmarking

```bash
# C/C++ benchmarks (from build directory)
./benchmarks/pqc_benchmark

# Rust benchmarks
cargo bench
```

### Code Quality

```bash
# Python linting and formatting
black python/
flake8 python/
mypy python/

# C/C++ formatting (if astyle is available)
astyle --style=linux src/**/*.c include/**/*.h
```

### Docker

```bash
docker build -t quantumshield .
docker run -it quantumshield
```

## Important Development Practices

### Security Considerations

- **Memory safety**: Always use secure zeroization for key material. In C, call `qs_kyber_keypair_free()` and similar cleanup functions.
- **Side-channel resistance**: When modifying cryptographic operations, maintain constant-time execution patterns.
- **Error handling**: Check return codes (`QS_SUCCESS`, `QS_ERROR_*` constants defined in headers).
- **Key sizes**: Different security levels have different key/ciphertext sizes. Use size query functions like `qs_kyber_public_key_size(security_level)`.

### Testing Requirements

- **Known Answer Tests (KAT)**: Located in `tests/kat/`, these verify compliance with NIST test vectors. Do not modify without updating to new NIST standards.
- **Unit tests**: In `tests/unit/`, test individual functions and modules.
- **Integration tests**: In `tests/integration/`, test end-to-end workflows and multi-component interactions.
- When adding new features, all three test types should be updated.

### Cross-Platform Compatibility

This library targets Linux, macOS, and Windows. When making changes:
- Use CMake platform-agnostic APIs
- Test on multiple platforms via CI/CD (see `.github/workflows/ci.yml`)
- Avoid platform-specific code unless necessary (and use `#ifdef` guards)

### Dependency Management

- **liboqs is required**: It provides the underlying PQC implementations. Version compatibility is critical.
- **OpenSSL 3.0+**: Required for TLS integration module only. If TLS features aren't needed, can be disabled via CMake option `-DENABLE_OPENSSL_INTEGRATION=OFF`.
- **Python cffi**: Required for Python bindings.

### API Stability

- Public C API headers in `include/quantumshield/` are the stable interface
- Internal implementation details in `src/` can change
- Python API in `python/quantumshield/__init__.py` mirrors C API design
- Breaking changes require version bump

### Build Options

Important CMake options:
- `-DBUILD_TESTS=ON/OFF` - Build test suite (default: ON)
- `-DBUILD_BENCHMARKS=ON/OFF` - Build performance benchmarks (default: ON)
- `-DBUILD_EXAMPLES=ON/OFF` - Build example applications (default: ON)
- `-DENABLE_OPENSSL_INTEGRATION=ON/OFF` - Build TLS module (default: ON)
- `-DCMAKE_BUILD_TYPE=Release/Debug` - Build type

Important Cargo features:
- `default` - Includes std, kyber, dilithium, tls
- `std` - Standard library support
- `kyber` - Kyber KEM implementation
- `dilithium` - Dilithium signatures
- `tls` - TLS integration via rustls
- `experimental` - Unstable features

## CI/CD Pipeline

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs:

1. **Security scanning**: Trivy, Bandit, CodeQL
2. **Multi-platform builds**: Linux, macOS, Windows
3. **Test execution**: C/C++ (ctest), Python (pytest), with coverage
4. **Benchmarks**: Performance regression testing
5. **Docker image build**: Published to GitHub Container Registry
6. **Dependency checks**: OWASP Dependency Check

All PRs must pass these checks before merging.

## File Organization

```
QuantumShield/
├── src/                    # C implementation
│   ├── kyber/             # Kyber KEM (kem.c)
│   ├── dilithium/         # Dilithium signatures (signature.c)
│   └── tls/               # Optional TLS integration
├── include/quantumshield/ # Public C headers
│   ├── kyber.h
│   └── dilithium.h
├── python/quantumshield/  # Python package
│   ├── __init__.py
│   ├── kyber.py
│   └── dilithium.py
├── tests/
│   ├── unit/              # Unit tests
│   ├── integration/       # Integration tests
│   └── kat/               # Known Answer Tests (NIST vectors)
├── examples/              # Example applications
├── benchmarks/            # Performance benchmarks
├── docs/                  # Documentation
├── CMakeLists.txt         # C/C++ build configuration
├── Cargo.toml            # Rust build configuration
└── setup.py              # Python package configuration
```

## Security Level Reference

| Algorithm    | Level | Classical | Quantum | Public Key | Secret Key | Ciphertext/Signature |
|-------------|-------|-----------|---------|------------|------------|---------------------|
| Kyber-512   | 1     | 128-bit   | 64-bit  | 800 bytes  | 1632 bytes | 768 bytes          |
| Kyber-768   | 3     | 192-bit   | 96-bit  | 1184 bytes | 2400 bytes | 1088 bytes         |
| Kyber-1024  | 5     | 256-bit   | 128-bit | 1568 bytes | 3168 bytes | 1568 bytes         |
| Dilithium2  | 2     | 128-bit   | 64-bit  | Variable   | Variable   | Variable           |
| Dilithium3  | 3     | 192-bit   | 96-bit  | Variable   | Variable   | Variable           |
| Dilithium5  | 5     | 256-bit   | 128-bit | Variable   | Variable   | Variable           |

Use `security_level=3` (Kyber-768/Dilithium3) as the recommended default for most applications.

## Common Gotchas

- **liboqs must be built and installed first** before building QuantumShield
- **Python package requires C library to be built** - run CMake build before `pip install`
- **Security levels are 1, 3, 5** (not 0, 1, 2) - this matches NIST naming conventions
- **TLS integration is optional** - disable with `-DENABLE_OPENSSL_INTEGRATION=OFF` if OpenSSL is not available
- **Windows builds require liboqs binaries** - may need to manually specify paths via CMake variables
