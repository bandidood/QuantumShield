"""Integration tests for hybrid Kyber+Dilithium workflows."""

import pytest
from quantumshield import KyberKEM, DilithiumSignature, KyberSecurityLevel, DilithiumSecurityLevel


class TestSecureKeyExchange:
    """Test complete secure key exchange workflow."""
    
    def test_authenticated_key_exchange(self):
        """Test authenticated key exchange between Alice and Bob."""
        # Alice's signature keys (for authentication)
        sig_alice = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        alice_sig_pk, alice_sig_sk = sig_alice.generate_keypair()
        
        # Bob's KEM keys (for key exchange)
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        bob_kem_pk, bob_kem_sk = kem.generate_keypair()
        
        # Alice creates and signs a key exchange message
        ciphertext, alice_shared_secret = kem.encapsulate(bob_kem_pk)
        signature = sig_alice.sign(ciphertext, alice_sig_sk)
        
        # Bob receives ciphertext and signature
        # First, verify it's from Alice
        assert sig_alice.verify(ciphertext, signature, alice_sig_pk)
        
        # Then decapsulate the shared secret
        bob_shared_secret = kem.decapsulate(ciphertext, bob_kem_sk)
        
        # Both should have the same shared secret
        assert alice_shared_secret == bob_shared_secret
        
    def test_bidirectional_authenticated_exchange(self):
        """Test bidirectional authenticated key exchange."""
        # Both Alice and Bob have signature and KEM keypairs
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        # Alice's keys
        alice_sig_pk, alice_sig_sk = sig.generate_keypair()
        alice_kem_pk, alice_kem_sk = kem.generate_keypair()
        
        # Bob's keys
        bob_sig_pk, bob_sig_sk = sig.generate_keypair()
        bob_kem_pk, bob_kem_sk = kem.generate_keypair()
        
        # Alice -> Bob: Authenticated key exchange
        ct_ab, secret_ab_alice = kem.encapsulate(bob_kem_pk)
        sig_ab = sig.sign(ct_ab, alice_sig_sk)
        
        # Bob verifies and decapsulates
        assert sig.verify(ct_ab, sig_ab, alice_sig_pk)
        secret_ab_bob = kem.decapsulate(ct_ab, bob_kem_sk)
        assert secret_ab_alice == secret_ab_bob
        
        # Bob -> Alice: Authenticated key exchange
        ct_ba, secret_ba_bob = kem.encapsulate(alice_kem_pk)
        sig_ba = sig.sign(ct_ba, bob_sig_sk)
        
        # Alice verifies and decapsulates
        assert sig.verify(ct_ba, sig_ba, bob_sig_pk)
        secret_ba_alice = kem.decapsulate(ct_ba, alice_kem_sk)
        assert secret_ba_bob == secret_ba_alice
        
        # Both directions successful
        assert len(secret_ab_alice) == 32
        assert len(secret_ba_bob) == 32


class TestMultiLevelSecurity:
    """Test workflows with different security levels."""
    
    def test_mixed_security_levels(self):
        """Test using different security levels for KEM and signatures."""
        # High security KEM, medium security signatures
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_5)
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        
        # Generate keys
        sig_pk, sig_sk = sig.generate_keypair()
        kem_pk, kem_sk = kem.generate_keypair()
        
        # Encapsulate and sign
        ciphertext, shared_secret = kem.encapsulate(kem_pk)
        signature = sig.sign(ciphertext, sig_sk)
        
        # Verify and decapsulate
        assert sig.verify(ciphertext, signature, sig_pk)
        recovered_secret = kem.decapsulate(ciphertext, kem_sk)
        assert shared_secret == recovered_secret
    
    def test_all_security_level_combinations(self):
        """Test all combinations of security levels work together."""
        kem_levels = [KyberSecurityLevel.LEVEL_1, KyberSecurityLevel.LEVEL_3, KyberSecurityLevel.LEVEL_5]
        sig_levels = [DilithiumSecurityLevel.LEVEL_2, DilithiumSecurityLevel.LEVEL_3, DilithiumSecurityLevel.LEVEL_5]
        
        for kem_level in kem_levels:
            for sig_level in sig_levels:
                kem = KyberKEM(security_level=kem_level)
                sig = DilithiumSignature(security_level=sig_level)
                
                # Generate keys
                sig_pk, sig_sk = sig.generate_keypair()
                kem_pk, kem_sk = kem.generate_keypair()
                
                # Execute workflow
                ct, secret1 = kem.encapsulate(kem_pk)
                signature = sig.sign(ct, sig_sk)
                
                assert sig.verify(ct, signature, sig_pk)
                secret2 = kem.decapsulate(ct, kem_sk)
                assert secret1 == secret2


class TestMessageIntegrity:
    """Test message integrity and authentication."""
    
    def test_detect_man_in_the_middle(self):
        """Test that MITM attacks are detected."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        # Alice and Bob keys
        alice_sig_pk, alice_sig_sk = sig.generate_keypair()
        bob_kem_pk, bob_kem_sk = kem.generate_keypair()
        
        # Eve (attacker) keys
        eve_kem_pk, eve_kem_sk = kem.generate_keypair()
        
        # Alice sends to Bob
        ct_alice, secret_alice = kem.encapsulate(bob_kem_pk)
        sig_alice = sig.sign(ct_alice, alice_sig_sk)
        
        # Eve intercepts and tries to substitute her own ciphertext
        ct_eve, secret_eve = kem.encapsulate(eve_kem_pk)
        
        # Bob verifies signature on Eve's ciphertext - should fail!
        assert not sig.verify(ct_eve, sig_alice, alice_sig_pk)
        
    def test_replay_attack_prevention(self):
        """Test that replay attacks are detectable (by incorporating nonces)."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        sig_pk, sig_sk = sig.generate_keypair()
        kem_pk, kem_sk = kem.generate_keypair()
        
        # Session 1
        nonce1 = b"session_1_nonce"
        ct1, secret1 = kem.encapsulate(kem_pk)
        message1 = nonce1 + ct1
        sig1 = sig.sign(message1, sig_sk)
        
        # Verify session 1
        assert sig.verify(message1, sig1, sig_pk)
        
        # Session 2 - different nonce
        nonce2 = b"session_2_nonce"
        ct2, secret2 = kem.encapsulate(kem_pk)
        message2 = nonce2 + ct2
        sig2 = sig.sign(message2, sig_sk)
        
        # Replaying session 1 signature with session 2 nonce should fail
        replayed_message = nonce2 + ct1
        assert not sig.verify(replayed_message, sig1, sig_pk)


class TestPerformanceScale:
    """Test performance with multiple operations."""
    
    def test_multiple_key_exchanges(self):
        """Test performing multiple key exchanges in sequence."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        
        sig_pk, sig_sk = sig.generate_keypair()
        kem_pk, kem_sk = kem.generate_keypair()
        
        # Perform 10 key exchanges
        for i in range(10):
            ct, secret_sender = kem.encapsulate(kem_pk)
            signature = sig.sign(ct, sig_sk)
            
            assert sig.verify(ct, signature, sig_pk)
            secret_receiver = kem.decapsulate(ct, kem_sk)
            assert secret_sender == secret_receiver
    
    def test_multiple_signatures_same_key(self):
        """Test signing multiple messages with the same key."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        pk, sk = sig.generate_keypair()
        
        signatures = []
        messages = [f"Message {i}".encode() for i in range(20)]
        
        # Sign all messages
        for msg in messages:
            signature = sig.sign(msg, sk)
            signatures.append(signature)
        
        # Verify all signatures
        for msg, signature in zip(messages, signatures):
            assert sig.verify(msg, signature, pk)
        
        # Verify signatures are unique
        assert len(set(signatures)) == len(signatures)


class TestErrorRecovery:
    """Test error handling and recovery in workflows."""
    
    def test_corrupted_ciphertext_handling(self):
        """Test graceful handling of corrupted ciphertext."""
        kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        pk, sk = kem.generate_keypair()
        
        ct, _ = kem.encapsulate(pk)
        
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 0xFF
        corrupted_ct = bytes(corrupted_ct)
        
        # Decapsulation should still work (but produce different secret)
        # This is by design - Kyber is designed to always return a secret
        secret = kem.decapsulate(corrupted_ct, sk)
        assert isinstance(secret, bytes)
        assert len(secret) == 32
    
    def test_key_reuse_safety(self):
        """Test that keys can be safely reused for multiple operations."""
        sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
        pk, sk = sig.generate_keypair()
        
        # Sign 100 different messages with same key
        for i in range(100):
            message = f"Message {i}".encode()
            signature = sig.sign(message, sk)
            assert sig.verify(message, signature, pk)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
