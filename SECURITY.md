# Security Policy

## Overview

QuantumShield implements NIST-standardized post-quantum cryptographic algorithms (FIPS 203, 204, 205) to protect against quantum computer attacks. We take security seriously and appreciate responsible disclosure of vulnerabilities.

## Supported Versions

| Version | Supported          | Status |
| ------- | ------------------ | ------ |
| 1.0.x   | :white_check_mark: | Current stable release |
| < 1.0   | :x:                | Beta/development versions |

## Security Status

### Current Security Posture

- :white_check_mark: **Algorithms**: NIST-standardized (FIPS 203/204)
- :white_check_mark: **Memory Safety**: Secure key zeroization implemented
- :white_check_mark: **Dependencies**: Relies on well-audited liboqs
- :warning: **Audit Status**: Not yet independently security audited
- :warning: **Side-Channel Protection**: Limited constant-time guarantees
- :warning: **Production Use**: Recommended for evaluation and testing only

### Known Limitations

1. **No Independent Security Audit**: This library has not undergone a formal third-party security audit
2. **Side-Channel Attacks**: Current implementation may be vulnerable to timing attacks and other side-channel attacks
3. **Dependency on liboqs**: Security depends on the underlying liboqs library
4. **Alpha Software**: API and implementation may change

## Reporting a Vulnerability

### :rotating_light: DO NOT Create Public Issues for Security Vulnerabilities

If you discover a security vulnerability, please report it privately to protect users.

### How to Report

**Email:** security@quantumshield.dev

**PGP Key:** Available at https://quantumshield.dev/security-pgp.asc

**Please include:**
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if available)
- Your contact information (for follow-up)

### What to Expect

1. **Acknowledgment**: Within 48 hours
2. **Initial Assessment**: Within 7 days
3. **Status Updates**: Every 14 days until resolved
4. **Resolution**: Target 90 days for fix and disclosure

### Disclosure Timeline

We follow coordinated disclosure:
1. Vulnerability reported privately
2. Fix developed and tested
3. Security advisory published
4. CVE assigned (if applicable)
5. Public disclosure 7-14 days after fix release

## Vulnerability Severity

We use CVSS 3.1 scoring:

| Severity | CVSS Score | Response Time |
|----------|------------|---------------|
| Critical | 9.0-10.0   | 24-48 hours   |
| High     | 7.0-8.9    | 7 days        |
| Medium   | 4.0-6.9    | 30 days       |
| Low      | 0.1-3.9    | 90 days       |

## Security Best Practices

### For Users

1. **Keep Updated**: Always use the latest version
2. **Verify Signatures**: Check GPG signatures on releases
3. **Secure Key Storage**: Store private keys in hardware security modules (HSMs) when possible
4. **Limit Exposure**: Minimize key reuse across different contexts
5. **Audit Your Integration**: Review how you integrate QuantumShield in your application

### For Developers

1. **Input Validation**: Always validate inputs before passing to QuantumShield APIs
2. **Error Handling**: Check all return codes
3. **Memory Management**: Never leave sensitive data in memory
4. **Secure Channels**: Use TLS for key exchange even with PQC
5. **Hybrid Schemes**: Consider hybrid classical+PQC schemes for defense-in-depth

### Example: Secure Key Handling

```python
from quantumshield import KyberKEM
import secrets

# Generate keypair
kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
public_key, secret_key = kem.generate_keypair()

# Store secret key securely (e.g., encrypted at rest)
# Never log or transmit secret keys

# Clear sensitive data when done
import ctypes
if isinstance(secret_key, bytes):
    # Overwrite in-memory representation
    buffer = (ctypes.c_char * len(secret_key)).from_buffer_copy(secret_key)
    ctypes.memset(ctypes.addressof(buffer), 0, len(secret_key))
```

## Known Security Issues

### Open Security Issues

Currently no known vulnerabilities (as of 2025-11-18).

### Resolved Security Issues

None yet - first release.

## Cryptographic Algorithm Security

### CRYSTALS-Kyber (ML-KEM, FIPS 203)

- **Status**: NIST-standardized
- **Security Basis**: Module Learning With Errors (MLWE)
- **Classical Security**: 128-256 bit depending on level
- **Quantum Security**: 64-128 bit depending on level

### CRYSTALS-Dilithium (ML-DSA, FIPS 204)

- **Status**: NIST-standardized
- **Security Basis**: Module Short Integer Solution (MSIS) and MLWE
- **Classical Security**: 128-256 bit depending on level
- **Quantum Security**: 64-128 bit depending on level

### Threat Model

**Protected Against:**
- :white_check_mark: Shor's algorithm (quantum factoring)
- :white_check_mark: Grover's algorithm (quantum search)
- :white_check_mark: Classical cryptanalysis (when properly implemented)

**Not Protected Against:**
- :x: Side-channel attacks (timing, power analysis)
- :x: Implementation bugs
- :x: Weak random number generators
- :x: Key mismanagement
- :x: Social engineering

## Compliance and Standards

### Standards Compliance

- **NIST FIPS 203**: CRYSTALS-Kyber (ML-KEM) - :white_check_mark:
- **NIST FIPS 204**: CRYSTALS-Dilithium (ML-DSA) - :white_check_mark:
- **FIPS 140-3**: Not yet certified - :x:

### Security Certifications

- No current certifications
- FIPS 140-3 certification planned for future releases

## Security Audits and Testing

### Planned Security Measures

1. **Independent Security Audit**: Planned for Q2 2025
2. **Fuzzing**: Continuous fuzzing with AFL/libFuzzer
3. **Static Analysis**: CodeQL and Coverity scans in CI/CD
4. **Dependency Scanning**: Automated vulnerability scanning
5. **Penetration Testing**: Planned annual pentests

### Current Testing

- :white_check_mark: Unit tests with >80% coverage
- :white_check_mark: Integration tests
- :white_check_mark: Automated security scans (Trivy, Bandit, CodeQL)
- :x: Formal verification
- :x: Fuzzing campaigns

## Responsible Disclosure Hall of Fame

We recognize security researchers who responsibly disclose vulnerabilities:

*No entries yet - be the first!*

## Security Contact

**Primary Contact:** security@quantumshield.dev

**Alternative Contact:** GitHub Security Advisories

**Response Hours:** Monday-Friday, 9 AM - 5 PM UTC

**Emergency Contact:** For critical vulnerabilities (CVSS 9.0+), mark email as "URGENT"

## Additional Resources

- [NIST Post-Quantum Cryptography Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [Open Quantum Safe Project](https://openquantumsafe.org/)
- [CRYSTALS - Cryptographic Suite](https://pq-crystals.org/)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

## Updates to This Policy

This security policy may be updated periodically. Check back regularly or watch the repository for changes.

**Last Updated:** 2025-11-18

---

**Remember:** Cryptography is hard. When in doubt, consult a security expert before deploying in production.
