# Contributing to QuantumShield

Thank you for your interest in contributing to QuantumShield! This document provides guidelines for contributing to the project.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Process](#development-process)
- [Code Style](#code-style)
- [Testing](#testing)
- [Submitting Changes](#submitting-changes)
- [Security Issues](#security-issues)

## Code of Conduct

We are committed to providing a welcoming and inclusive environment. Please be respectful and constructive in all interactions.

## Getting Started

### Prerequisites

Before you begin, ensure you have:
- CMake 3.15+
- C11/C++17 compatible compiler (GCC, Clang, or MSVC)
- Python 3.8+
- [liboqs](https://github.com/open-quantum-safe/liboqs) installed
- OpenSSL 3.0+

### Setting Up Development Environment

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/yourusername/quantumshield.git
   cd quantumshield
   ```

3. Build the C/C++ library:
   ```bash
   mkdir build && cd build
   cmake .. -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON
   cmake --build .
   ```

4. Install Python package in development mode:
   ```bash
   pip install -e .[dev]
   ```

## Development Process

### Branching Strategy

- `main` - Production-ready code
- `develop` - Integration branch for features
- `feature/*` - New features
- `bugfix/*` - Bug fixes
- `hotfix/*` - Critical production fixes

### Workflow

1. Create a feature branch:
   ```bash
   git checkout -b feature/my-new-feature develop
   ```

2. Make your changes
3. Write tests for your changes
4. Run tests locally
5. Commit your changes
6. Push to your fork
7. Open a Pull Request

## Code Style

### C/C++ Code

- Follow the existing code style
- Use descriptive variable and function names
- Document all public APIs with comments
- Keep functions focused and concise
- Maximum line length: 100 characters

**Formatting:**
```bash
# Use clang-format (configuration in .clang-format)
clang-format -i src/**/*.c include/**/*.h
```

**Key Guidelines:**
- Always check for NULL pointers
- Free all allocated memory
- Zero sensitive data before freeing (`memset` for secrets)
- Use const for read-only parameters
- Return explicit error codes

### Python Code

- Follow PEP 8 style guide
- Use type hints for all functions
- Document all classes and public methods
- Maximum line length: 100 characters

**Formatting:**
```bash
# Format with black
black python/

# Check with flake8
flake8 python/ --max-line-length=100

# Type check with mypy
mypy python/quantumshield --ignore-missing-imports
```

**Key Guidelines:**
- Use descriptive variable names
- Prefer explicit over implicit
- Handle errors gracefully
- Document edge cases

## Testing

### C/C++ Tests

Run C/C++ tests with CTest:
```bash
cd build
ctest --output-on-failure
```

### Python Tests

Run Python tests with pytest:
```bash
# All tests
pytest tests/ -v

# With coverage
pytest tests/ -v --cov=quantumshield --cov-report=html

# Specific test file
pytest tests/unit/test_kyber.py -v
```

### Writing Tests

- Write tests for all new features
- Include both positive and negative test cases
- Test edge cases and error conditions
- Aim for >80% code coverage

**Example Python Test:**
```python
def test_kyber_keypair_generation():
    """Test that Kyber generates valid keypairs."""
    kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
    pk, sk = kem.generate_keypair()

    assert isinstance(pk, bytes)
    assert isinstance(sk, bytes)
    assert len(pk) == 1184  # Expected size for Level 3
```

## Submitting Changes

### Pull Request Process

1. **Update Documentation**: Ensure README and API docs reflect your changes
2. **Add Tests**: All new code must have corresponding tests
3. **Run Full Test Suite**: Ensure all tests pass
4. **Update CHANGELOG**: Add entry describing your changes
5. **Fill PR Template**: Provide clear description of changes

### Pull Request Checklist

- [ ] Code follows project style guidelines
- [ ] Tests added and passing
- [ ] Documentation updated
- [ ] CHANGELOG.md updated
- [ ] No merge conflicts
- [ ] Commits are signed (if required)

### Commit Messages

Follow conventional commit format:

```
<type>(<scope>): <subject>

<body>

<footer>
```

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation only
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

**Example:**
```
feat(kyber): add support for Kyber-512 security level

Implement Kyber-512 (Level 1) key generation and encapsulation.
This provides 128-bit classical security for resource-constrained
environments.

Closes #123
```

## Code Review Process

1. All PRs require at least one approving review
2. CI/CD pipeline must pass (tests, linters, security scans)
3. Address reviewer feedback promptly
4. Squash commits before merging (if requested)

## Security Issues

**DO NOT** open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md) for responsible disclosure process.

## Performance Considerations

When contributing performance-sensitive code:

1. Run benchmarks before and after changes:
   ```bash
   ./build/benchmarks/pqc_benchmark
   ```

2. Document performance impact in PR description
3. Consider constant-time implementations for cryptographic operations
4. Avoid unnecessary memory allocations in hot paths

## Documentation

### API Documentation

- C/C++: Use Doxygen-style comments
- Python: Use Google-style docstrings

**C Example:**
```c
/**
 * @brief Generate a Kyber keypair
 *
 * @param keypair Pointer to keypair structure (output)
 * @param security_level Security level (1, 3, or 5)
 * @return QS_SUCCESS on success, error code otherwise
 */
int qs_kyber_keypair_generate(qs_kyber_keypair_t *keypair, int security_level);
```

**Python Example:**
```python
def generate_keypair(self) -> Tuple[bytes, bytes]:
    """
    Generate a new Kyber keypair.

    Returns:
        Tuple of (public_key, secret_key) as bytes

    Raises:
        RuntimeError: If key generation fails
    """
```

## Dependencies

When adding new dependencies:

1. Justify the need in PR description
2. Ensure compatibility with supported platforms
3. Update requirements files:
   - C/C++: Update CMakeLists.txt
   - Python: Update setup.py
4. Document installation instructions

## Platform Support

QuantumShield targets:
- Linux (Ubuntu 20.04+, Debian 11+)
- macOS (11+)
- Windows (10+)

Test your changes on multiple platforms if possible, especially for platform-specific code.

## Questions?

- Open a discussion on GitHub
- Check existing issues and documentation
- Contact maintainers: contact@quantumshield.dev

## Recognition

Contributors will be recognized in:
- CONTRIBUTORS.md file
- Release notes
- Project README

Thank you for contributing to QuantumShield and helping secure communications against quantum threats!
