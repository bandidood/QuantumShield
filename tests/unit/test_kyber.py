"""Unit tests for Kyber KEM implementation."""

import pytest
from quantumshield import KyberKEM, KyberSecurityLevel


class TestKyberKeyGeneration:
    """Test Kyber keypair generation."""
    
    def test_generate_keypair_level1(self):
        """Test keypair generation for security level 1 (Kyber-512)."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_1)
        public_key, secret_key = kem.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 800
        assert len(secret_key) == 1632
    
    def test_generate_keypair_level3(self):
        """Test keypair generation for security level 3 (Kyber-768)."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        public_key, secret_key = kem.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 1184
        assert len(secret_key) == 2400
    
    def test_generate_keypair_level5(self):
        """Test keypair generation for security level 5 (Kyber-1024)."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_5)
        public_key, secret_key = kem.generate_keypair()
        
        assert isinstance(public_key, bytes)
        assert isinstance(secret_key, bytes)
        assert len(public_key) == 1568
        assert len(secret_key) == 3168
    
    def test_keypair_uniqueness(self):
        """Test that generated keypairs are unique."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        pk1, sk1 = kem.generate_keypair()
        pk2, sk2 = kem.generate_keypair()
        
        assert pk1 != pk2
        assert sk1 != sk2


class TestKyberEncapsulation:
    """Test Kyber encapsulation and decapsulation."""
    
    def test_encap_decap_level1(self):
        """Test encapsulation/decapsulation for level 1."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_1)
        public_key, secret_key = kem.generate_keypair()
        
        ciphertext, shared_secret_sender = kem.encapsulate(public_key)
        shared_secret_receiver = kem.decapsulate(ciphertext, secret_key)
        
        assert shared_secret_sender == shared_secret_receiver
        assert len(shared_secret_sender) == 32
        assert len(ciphertext) == 768
    
    def test_encap_decap_level3(self):
        """Test encapsulation/decapsulation for level 3."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        public_key, secret_key = kem.generate_keypair()
        
        ciphertext, shared_secret_sender = kem.encapsulate(public_key)
        shared_secret_receiver = kem.decapsulate(ciphertext, secret_key)
        
        assert shared_secret_sender == shared_secret_receiver
        assert len(shared_secret_sender) == 32
        assert len(ciphertext) == 1088
    
    def test_encap_decap_level5(self):
        """Test encapsulation/decapsulation for level 5."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_5)
        public_key, secret_key = kem.generate_keypair()
        
        ciphertext, shared_secret_sender = kem.encapsulate(public_key)
        shared_secret_receiver = kem.decapsulate(ciphertext, secret_key)
        
        assert shared_secret_sender == shared_secret_receiver
        assert len(shared_secret_sender) == 32
        assert len(ciphertext) == 1568
    
    def test_different_ciphertexts(self):
        """Test that multiple encapsulations produce different ciphertexts."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        public_key, secret_key = kem.generate_keypair()
        
        ct1, ss1 = kem.encapsulate(public_key)
        ct2, ss2 = kem.encapsulate(public_key)
        
        # Ciphertexts should be different (randomized)
        assert ct1 != ct2
        # Shared secrets will also be different
        assert ss1 != ss2
    
    def test_wrong_key_fails(self):
        """Test that decapsulation with wrong key produces different secret."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        pk1, sk1 = kem.generate_keypair()
        pk2, sk2 = kem.generate_keypair()
        
        ciphertext, shared_secret = kem.encapsulate(pk1)
        
        # Decapsulating with wrong key should give different result
        wrong_secret = kem.decapsulate(ciphertext, sk2)
        assert wrong_secret != shared_secret


class TestKyberErrorHandling:
    """Test error handling in Kyber implementation."""
    
    def test_encapsulate_invalid_key_length(self):
        """Test encapsulation with invalid public key length."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        with pytest.raises(RuntimeError):
            kem.encapsulate(b"invalid_key")
    
    def test_decapsulate_invalid_key_length(self):
        """Test decapsulation with invalid secret key length."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        public_key, _ = kem.generate_keypair()
        ciphertext, _ = kem.encapsulate(public_key)
        
        with pytest.raises(RuntimeError):
            kem.decapsulate(ciphertext, b"invalid_key")
    
    def test_decapsulate_invalid_ciphertext_length(self):
        """Test decapsulation with invalid ciphertext length."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        _, secret_key = kem.generate_keypair()
        
        with pytest.raises(RuntimeError):
            kem.decapsulate(b"invalid_ct", secret_key)


class TestKyberCrossLevel:
    """Test interactions between different security levels."""
    
    def test_level1_with_level3_key_fails(self):
        """Test that level 1 KEM rejects level 3 keys."""
        kem1 = KyberKEM(security_level=KyberSecurityLevel.LEVEL_1)
        kem3 = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        pk3, _ = kem3.generate_keypair()
        
        # Level 1 KEM should reject level 3 public key
        with pytest.raises(RuntimeError):
            kem1.encapsulate(pk3)
    
    def test_deterministic_sizes(self):
        """Test that key sizes are deterministic for each level."""
        levels = [
            (KyberSecurityLevel.LEVEL_1, 800, 1632, 768),
            (KyberSecurityLevel.LEVEL_3, 1184, 2400, 1088),
            (KyberSecurityLevel.LEVEL_5, 1568, 3168, 1568),
        ]
        
        for level, expected_pk, expected_sk, expected_ct in levels:
            kem = KyberKEM(security_level=level)
            pk, sk = kem.generate_keypair()
            ct, _ = kem.encapsulate(pk)
            
            assert len(pk) == expected_pk
            assert len(sk) == expected_sk
            assert len(ct) == expected_ct


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
