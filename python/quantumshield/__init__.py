"""
QuantumShield - Post-Quantum Cryptography Library

A comprehensive implementation of NIST-standardized post-quantum cryptographic
algorithms, including CRYSTALS-Kyber (ML-KEM) and CRYSTALS-Dilithium (ML-DSA).
"""

from .kyber import KyberKEM, KyberSecurityLevel
from .dilithium import DilithiumSignature, DilithiumSecurityLevel

__version__ = "1.0.0"
__author__ = "QuantumShield Contributors"

__all__ = [
    "KyberKEM",
    "KyberSecurityLevel",
    "DilithiumSignature",
    "DilithiumSecurityLevel",
]
