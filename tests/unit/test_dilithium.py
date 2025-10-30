"""Unit tests for Dilithium signature implementation."""

import pytest
from quantumshield import DilithiumSignature, DilithiumSecurityLevel


class TestDilithiumKeyGeneration:
    """Test Dilithium keypair generation."""
    
    def test_generate_keypair_level2(self):
        """Test keypair generation for security level 2 (Dilithium2)."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_2)
        public_key, secret_key = sig.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 1312
        assert len(secret_key) == 2528
    
    def test_generate_keypair_level3(self):
        """Test keypair generation for security level 3 (Dilithium3)."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 1952
        assert len(secret_key) == 4000
    
    def test_generate_keypair_level5(self):
        """Test keypair generation for security level 5 (Dilithium5)."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_5)
        public_key, secret_key = sig.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 2592
        assert len(secret_key) == 4864
    
    def test_keypair_uniqueness(self):
        """Test that generated keypairs are unique."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        
        pk1, sk1 = sig.generate_keypair()
        pk2, sk2 = sig.generate_keypair()
        
        assert pk1 != pk2
        assert sk1 != sk2


class TestDilithiumSigning:
    """Test Dilithium signing and verification."""
    
    def test_sign_verify_level2(self):
        """Test signing and verification for level 2."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_2)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"Test message for Dilithium2"
        signature = sig.sign(message, secret_key)
        
        assert isinstance(signature, bytes)
        assert len(signature) == 2420
        assert sig.verify(message, signature, public_key)
    
    def test_sign_verify_level3(self):
        """Test signing and verification for level 3."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"Test message for Dilithium3"
        signature = sig.sign(message, secret_key)
        
        assert isinstance(signature, bytes)
        assert len(signature) == 3293
        assert sig.verify(message, signature, public_key)
    
    def test_sign_verify_level5(self):
        """Test signing and verification for level 5."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_5)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"Test message for Dilithium5"
        signature = sig.sign(message, secret_key)
        
        assert isinstance(signature, bytes)
        assert len(signature) == 4595
        assert sig.verify(message, signature, public_key)
    
    def test_empty_message(self):
        """Test signing and verifying an empty message."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        message = b""
        signature = sig.sign(message, secret_key)
        
        assert sig.verify(message, signature, public_key)
    
    def test_long_message(self):
        """Test signing and verifying a long message."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        # 10KB message
        message = b"x" * 10240
        signature = sig.sign(message, secret_key)
        
        assert sig.verify(message, signature, public_key)
    
    def test_different_messages_different_signatures(self):
        """Test that different messages produce different signatures."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        msg1 = b"Message 1"
        msg2 = b"Message 2"
        
        sig1 = sig.sign(msg1, secret_key)
        sig2 = sig.sign(msg2, secret_key)
        
        assert sig1 != sig2


class TestDilithiumVerification:
    """Test Dilithium signature verification."""
    
    def test_tampered_message_fails(self):
        """Test that tampered message fails verification."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        original_message = b"Original message"
        tampered_message = b"Tampered message"
        
        signature = sig.sign(original_message, secret_key)
        
        assert not sig.verify(tampered_message, signature, public_key)
    
    def test_tampered_signature_fails(self):
        """Test that tampered signature fails verification."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"Test message"
        signature = sig.sign(message, secret_key)
        
        # Tamper with signature (flip a bit)
        tampered_sig = bytearray(signature)
        tampered_sig[0] ^= 0x01
        tampered_sig = bytes(tampered_sig)
        
        assert not sig.verify(message, tampered_sig, public_key)
    
    def test_wrong_public_key_fails(self):
        """Test that verification with wrong public key fails."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        
        pk1, sk1 = sig.generate_keypair()
        pk2, sk2 = sig.generate_keypair()
        
        message = b"Test message"
        signature = sig.sign(message, sk1)
        
        # Verification with wrong public key should fail
        assert not sig.verify(message, signature, pk2)
    
    def test_signature_not_reusable(self):
        """Test that signature from one message can't be used for another."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        msg1 = b"First message"
        msg2 = b"Second message"
        
        sig1 = sig.sign(msg1, secret_key)
        
        # Signature for msg1 should not verify msg2
        assert not sig.verify(msg2, sig1, public_key)


class TestDilithiumErrorHandling:
    """Test error handling in Dilithium implementation."""
    
    def test_sign_invalid_key_length(self):
        """Test signing with invalid secret key length."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        
        with pytest.raises(RuntimeError):
            sig.sign(b"message", b"invalid_key")
    
    def test_verify_invalid_key_length(self):
        """Test verification with invalid public key length."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"test"
        signature = sig.sign(message, secret_key)
        
        # Should fail gracefully with invalid key
        assert not sig.verify(message, signature, b"invalid_key")
    
    def test_verify_invalid_signature_length(self):
        """Test verification with invalid signature length."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        public_key, secret_key = sig.generate_keypair()
        
        message = b"test"
        
        # Should fail gracefully with invalid signature
        assert not sig.verify(message, b"invalid_sig", public_key)


class TestDilithiumCrossLevel:
    """Test interactions between different security levels."""
    
    def test_level2_signature_fails_level3_verify(self):
        """Test that level 2 signature fails level 3 verification."""
        sig2 = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_2)
        sig3 = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        
        pk2, sk2 = sig2.generate_keypair()
        
        message = b"Test message"
        signature = sig2.sign(message, sk2)
        
        # Level 3 verification should reject level 2 keys
        assert not sig3.verify(message, signature, pk2)
    
    def test_deterministic_sizes(self):
        """Test that key and signature sizes are deterministic for each level."""
        levels = [
            (DilithiumSecurityLevel.LEVEL_2, 1312, 2528, 2420),
            (DilithiumSecurityLevel.LEVEL_3, 1952, 4000, 3293),
            (DilithiumSecurityLevel.LEVEL_5, 2592, 4864, 4595),
        ]
        
        for level, expected_pk, expected_sk, expected_sig in levels:
            sig = DilithiumSignature(security_level=level)
            pk, sk = sig.generate_keypair()
            signature = sig.sign(b"test", sk)
            
            assert len(pk) == expected_pk
            assert len(sk) == expected_sk
            assert len(signature) == expected_sig


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
