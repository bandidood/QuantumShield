"""Python bindings for CRYSTALS-Kyber (ML-KEM) key encapsulation mechanism."""

import ctypes
from enum import IntEnum
from pathlib import Path
from typing import Tuple, Optional
import platform


class KyberSecurityLevel(IntEnum):
    """Security levels for Kyber algorithm."""
    LEVEL_1 = 1  # Kyber-512
    LEVEL_3 = 3  # Kyber-768
    LEVEL_5 = 5  # Kyber-1024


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
QS_ERROR_ENCAPS = -3
QS_ERROR_DECAPS = -4
QS_ERROR_MEMORY = -5


class _KyberKeypair(ctypes.Structure):
    """C structure for Kyber keypair."""
    _fields_ = [
        ("public_key", ctypes.POINTER(ctypes.c_uint8)),
        ("secret_key", ctypes.POINTER(ctypes.c_uint8)),
        ("public_key_len", ctypes.c_size_t),
        ("secret_key_len", ctypes.c_size_t),
        ("security_level", ctypes.c_int),
    ]


# Function prototypes
_lib.qs_kyber_keypair_generate.argtypes = [
    ctypes.POINTER(_KyberKeypair),
    ctypes.c_int
]
_lib.qs_kyber_keypair_generate.restype = ctypes.c_int

_lib.qs_kyber_encapsulate.argtypes = [
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t
]
_lib.qs_kyber_encapsulate.restype = ctypes.c_int

_lib.qs_kyber_decapsulate.argtypes = [
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t
]
_lib.qs_kyber_decapsulate.restype = ctypes.c_int

_lib.qs_kyber_keypair_free.argtypes = [ctypes.POINTER(_KyberKeypair)]
_lib.qs_kyber_keypair_free.restype = None

_lib.qs_kyber_public_key_size.argtypes = [ctypes.c_int]
_lib.qs_kyber_public_key_size.restype = ctypes.c_size_t

_lib.qs_kyber_ciphertext_size.argtypes = [ctypes.c_int]
_lib.qs_kyber_ciphertext_size.restype = ctypes.c_size_t


class KyberKEM:
    """
    CRYSTALS-Kyber Key Encapsulation Mechanism (ML-KEM).
    
    Implements the NIST FIPS 203 standard for post-quantum key encapsulation.
    Resistant to attacks from both classical and quantum computers.
    """
    
    def __init__(self, security_level: KyberSecurityLevel = KyberSecurityLevel.LEVEL_3):
        """
        Initialize Kyber KEM with specified security level.
        
        Args:
            security_level: Security level (1, 3, or 5)
        """
        self.security_level = security_level
        self._keypair: Optional[_KyberKeypair] = None
    
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a new Kyber keypair.
        
        Returns:
            Tuple of (public_key, secret_key) as bytes
        
        Raises:
            RuntimeError: If key generation fails
        """
        keypair = _KyberKeypair()
        result = _lib.qs_kyber_keypair_generate(
            ctypes.byref(keypair),
            self.security_level
        )
        
        if result != QS_SUCCESS:
            raise RuntimeError(f"Kyber key generation failed with code {result}")
        
        # Copy keys to Python bytes
        public_key = bytes(keypair.public_key[:keypair.public_key_len])
        secret_key = bytes(keypair.secret_key[:keypair.secret_key_len])
        
        # Free C memory
        _lib.qs_kyber_keypair_free(ctypes.byref(keypair))
        
        return public_key, secret_key
    
    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulate a shared secret using a public key.
        
        Args:
            public_key: Public key bytes
        
        Returns:
            Tuple of (ciphertext, shared_secret)
        
        Raises:
            RuntimeError: If encapsulation fails
        """
        ct_size = _lib.qs_kyber_ciphertext_size(self.security_level)
        ciphertext = (ctypes.c_uint8 * ct_size)()
        shared_secret = (ctypes.c_uint8 * 32)()
        
        pk_array = (ctypes.c_uint8 * len(public_key)).from_buffer_copy(public_key)
        
        result = _lib.qs_kyber_encapsulate(
            ciphertext,
            shared_secret,
            pk_array,
            len(public_key)
        )
        
        if result != QS_SUCCESS:
            raise RuntimeError(f"Kyber encapsulation failed with code {result}")
        
        return bytes(ciphertext), bytes(shared_secret)
    
    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        """
        Decapsulate a shared secret using a secret key.
        
        Args:
            ciphertext: Ciphertext bytes
            secret_key: Secret key bytes
        
        Returns:
            Shared secret bytes
        
        Raises:
            RuntimeError: If decapsulation fails
        """
        shared_secret = (ctypes.c_uint8 * 32)()
        ct_array = (ctypes.c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext)
        sk_array = (ctypes.c_uint8 * len(secret_key)).from_buffer_copy(secret_key)
        
        result = _lib.qs_kyber_decapsulate(
            shared_secret,
            ct_array,
            len(ciphertext),
            sk_array,
            len(secret_key)
        )
        
        if result != QS_SUCCESS:
            raise RuntimeError(f"Kyber decapsulation failed with code {result}")
        
        return bytes(shared_secret)
