"""Python bindings for CRYSTALS-Dilithium (ML-DSA) digital signatures."""

import ctypes
from enum import IntEnum
from pathlib import Path
from typing import Tuple, Optional
import platform


class DilithiumSecurityLevel(IntEnum):
    """Security levels for Dilithium algorithm."""
    LEVEL_2 = 2  # Dilithium2
    LEVEL_3 = 3  # Dilithium3
    LEVEL_5 = 5  # Dilithium5


def _load_library():
    """Load the QuantumShield shared library."""
    system = platform.system()
    if system == "Windows":
        lib_name = "quantumshield.dll"
    elif system == "Darwin":
        lib_name = "libquantumshield.dylib"
    else:
        lib_name = "libquantumshield.so"
    
    # Try to find library in standard locations
    lib_paths = [
        Path(__file__).parent.parent.parent / "build" / lib_name,
        Path(__file__).parent.parent.parent / "lib" / lib_name,
        Path("/usr/local/lib") / lib_name,
        Path("/usr/lib") / lib_name,
    ]
    
    for lib_path in lib_paths:
        if lib_path.exists():
            return ctypes.CDLL(str(lib_path))
    
    # Try system library path
    try:
        return ctypes.CDLL(lib_name)
    except OSError:
        raise ImportError(
            f"Could not find QuantumShield library ({lib_name}). "
            "Please compile the C library first."
        )


# Load library and define C function signatures
_lib = _load_library()

# Error codes
QS_SUCCESS = 0
QS_ERROR_INVALID_ARG = -1
QS_ERROR_KEYGEN = -2
QS_ERROR_SIGN = -6
QS_ERROR_VERIFY = -7
QS_ERROR_MEMORY = -5


class _DilithiumKeypair(ctypes.Structure):
    """C structure for Dilithium keypair."""
    _fields_ = [
        ("public_key", ctypes.POINTER(ctypes.c_uint8)),
        ("secret_key", ctypes.POINTER(ctypes.c_uint8)),
        ("public_key_len", ctypes.c_size_t),
        ("secret_key_len", ctypes.c_size_t),
        ("security_level", ctypes.c_int),
    ]


class _DilithiumSignature(ctypes.Structure):
    """C structure for Dilithium signature."""
    _fields_ = [
        ("signature", ctypes.POINTER(ctypes.c_uint8)),
        ("signature_len", ctypes.c_size_t),
    ]


# Function prototypes
_lib.qs_dilithium_keypair_generate.argtypes = [
    ctypes.POINTER(_DilithiumKeypair),
    ctypes.c_int
]
_lib.qs_dilithium_keypair_generate.restype = ctypes.c_int

_lib.qs_dilithium_sign.argtypes = [
    ctypes.POINTER(_DilithiumSignature),
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t
]
_lib.qs_dilithium_sign.restype = ctypes.c_int

_lib.qs_dilithium_verify.argtypes = [
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t
]
_lib.qs_dilithium_verify.restype = ctypes.c_int

_lib.qs_dilithium_keypair_free.argtypes = [ctypes.POINTER(_DilithiumKeypair)]
_lib.qs_dilithium_keypair_free.restype = None

_lib.qs_dilithium_signature_free.argtypes = [ctypes.POINTER(_DilithiumSignature)]
_lib.qs_dilithium_signature_free.restype = None

_lib.qs_dilithium_public_key_size.argtypes = [ctypes.c_int]
_lib.qs_dilithium_public_key_size.restype = ctypes.c_size_t

_lib.qs_dilithium_signature_size.argtypes = [ctypes.c_int]
_lib.qs_dilithium_signature_size.restype = ctypes.c_size_t


class DilithiumSignature:
    """
    CRYSTALS-Dilithium Digital Signature Algorithm (ML-DSA).
    
    Implements the NIST FIPS 204 standard for post-quantum digital signatures.
    Resistant to attacks from both classical and quantum computers.
    """
    
    def __init__(self, security_level: DilithiumSecurityLevel = DilithiumSecurityLevel.LEVEL_3):
        """
        Initialize Dilithium signature scheme with specified security level.
        
        Args:
            security_level: Security level (2, 3, or 5)
        """
        self.security_level = security_level
    
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a new Dilithium keypair.
        
        Returns:
            Tuple of (public_key, secret_key) as bytes
        
        Raises:
            RuntimeError: If key generation fails
        """
        keypair = _DilithiumKeypair()
        result = _lib.qs_dilithium_keypair_generate(
            ctypes.byref(keypair),
            self.security_level
        )
        
        if result != QS_SUCCESS:
            raise RuntimeError(f"Dilithium key generation failed with code {result}")
        
        # Copy keys to Python bytes
        public_key = bytes(keypair.public_key[:keypair.public_key_len])
        secret_key = bytes(keypair.secret_key[:keypair.secret_key_len])
        
        # Free C memory
        _lib.qs_dilithium_keypair_free(ctypes.byref(keypair))
        
        return public_key, secret_key
    
    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        """
        Sign a message using the secret key.
        
        Args:
            message: Message bytes to sign
            secret_key: Secret key bytes
        
        Returns:
            Signature bytes
        
        Raises:
            RuntimeError: If signing fails
        """
        signature = _DilithiumSignature()
        msg_array = (ctypes.c_uint8 * len(message)).from_buffer_copy(message)
        sk_array = (ctypes.c_uint8 * len(secret_key)).from_buffer_copy(secret_key)
        
        result = _lib.qs_dilithium_sign(
            ctypes.byref(signature),
            msg_array,
            len(message),
            sk_array,
            len(secret_key)
        )
        
        if result != QS_SUCCESS:
            raise RuntimeError(f"Dilithium signing failed with code {result}")
        
        # Copy signature to Python bytes
        sig_bytes = bytes(signature.signature[:signature.signature_len])
        
        # Free C memory
        _lib.qs_dilithium_signature_free(ctypes.byref(signature))
        
        return sig_bytes
    
    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """
        Verify a signature using the public key.
        
        Args:
            message: Original message bytes
            signature: Signature bytes
            public_key: Public key bytes
        
        Returns:
            True if signature is valid, False otherwise
        """
        msg_array = (ctypes.c_uint8 * len(message)).from_buffer_copy(message)
        sig_array = (ctypes.c_uint8 * len(signature)).from_buffer_copy(signature)
        pk_array = (ctypes.c_uint8 * len(public_key)).from_buffer_copy(public_key)
        
        result = _lib.qs_dilithium_verify(
            msg_array,
            len(message),
            sig_array,
            len(signature),
            pk_array,
            len(public_key)
        )
        
        return result == QS_SUCCESS
