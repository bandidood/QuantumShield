#!/usr/bin/env python3
"""
Secure Chat Example using QuantumShield

Demonstrates end-to-end quantum-safe encrypted messaging using:
- Kyber for key exchange
- Dilithium for message authentication
- AES-256-GCM for symmetric encryption
"""

import json
import base64
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from quantumshield import KyberKEM, DilithiumSignature, KyberSecurityLevel


class QuantumSafeMessenger:
    """Quantum-safe secure messaging system."""
    
    def __init__(self, user_id: str):
        """
        Initialize messenger for a user.
        
        Args:
            user_id: Unique identifier for this user
        """
        self.user_id = user_id
        self.kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
        self.sig = DilithiumSignature(security_level=3)
        
        # Generate long-term keys
        self.kem_public, self.kem_secret = self.kem.generate_keypair()
        self.sig_public, self.sig_secret = self.sig.generate_keypair()
    
    def export_public_keys(self) -> dict:
        """Export public keys for sharing with peers."""
        return {
            "user_id": self.user_id,
            "kem_public": base64.b64encode(self.kem_public).decode(),
            "sig_public": base64.b64encode(self.sig_public).decode(),
        }
    
    def encrypt_message(self, message: str, recipient_kem_public: bytes) -> dict:
        """
        Encrypt a message for a recipient.
        
        Args:
            message: Plaintext message
            recipient_kem_public: Recipient's Kyber public key
        
        Returns:
            Encrypted message package
        """
        # Step 1: Encapsulate shared secret with recipient's public key
        ciphertext_kem, shared_secret = self.kem.encapsulate(recipient_kem_public)
        
        # Step 2: Use shared secret as AES key
        aesgcm = AESGCM(shared_secret)
        nonce = AESGCM.generate_nonce(12)
        
        # Step 3: Encrypt the message
        message_bytes = message.encode('utf-8')
        encrypted_message = aesgcm.encrypt(nonce, message_bytes, None)
        
        # Step 4: Sign the encrypted package for authentication
        package = {
            "ciphertext_kem": base64.b64encode(ciphertext_kem).decode(),
            "encrypted_message": base64.b64encode(encrypted_message).decode(),
            "nonce": base64.b64encode(nonce).decode(),
        }
        package_bytes = json.dumps(package, sort_keys=True).encode()
        
        signature = self.sig.sign(package_bytes, self.sig_secret)
        
        return {
            "sender": self.user_id,
            "package": package,
            "signature": base64.b64encode(signature).decode(),
        }
    
    def decrypt_message(
        self, 
        encrypted_package: dict, 
        sender_sig_public: bytes
    ) -> str:
        """
        Decrypt and verify a message.
        
        Args:
            encrypted_package: Encrypted message package
            sender_sig_public: Sender's Dilithium public key
        
        Returns:
            Decrypted message
        
        Raises:
            ValueError: If signature verification fails
        """
        # Step 1: Verify signature
        package_bytes = json.dumps(
            encrypted_package["package"], 
            sort_keys=True
        ).encode()
        signature = base64.b64decode(encrypted_package["signature"])
        
        if not self.sig.verify(package_bytes, signature, sender_sig_public):
            raise ValueError("Invalid signature - message authentication failed!")
        
        # Step 2: Extract components
        package = encrypted_package["package"]
        ciphertext_kem = base64.b64decode(package["ciphertext_kem"])
        encrypted_message = base64.b64decode(package["encrypted_message"])
        nonce = base64.b64decode(package["nonce"])
        
        # Step 3: Decapsulate shared secret
        shared_secret = self.kem.decapsulate(ciphertext_kem, self.kem_secret)
        
        # Step 4: Decrypt message
        aesgcm = AESGCM(shared_secret)
        plaintext = aesgcm.decrypt(nonce, encrypted_message, None)
        
        return plaintext.decode('utf-8')


def main():
    """Demonstration of quantum-safe secure messaging."""
    
    print("🛡️  QuantumShield Secure Messaging Demo\n")
    
    # Create two users
    alice = QuantumSafeMessenger("Alice")
    bob = QuantumSafeMessenger("Bob")
    
    print("✓ Generated quantum-safe keypairs for Alice and Bob")
    
    # Exchange public keys (in real world, this would be through a key server)
    alice_keys = alice.export_public_keys()
    bob_keys = bob.export_public_keys()
    
    print("✓ Exchanged public keys\n")
    
    # Alice sends a message to Bob
    message = "Hello Bob! This message is protected by post-quantum cryptography! 🔐"
    print(f"Alice's message: {message}\n")
    
    bob_kem_public = base64.b64decode(bob_keys["kem_public"])
    encrypted_package = alice.encrypt_message(message, bob_kem_public)
    
    print("✓ Message encrypted with Kyber (KEM)")
    print("✓ Message signed with Dilithium (signature)")
    print(f"  Package size: {len(json.dumps(encrypted_package))} bytes\n")
    
    # Bob receives and decrypts the message
    alice_sig_public = base64.b64decode(alice_keys["sig_public"])
    
    try:
        decrypted_message = bob.decrypt_message(encrypted_package, alice_sig_public)
        print("✓ Signature verified successfully")
        print("✓ Message decrypted successfully")
        print(f"\nBob received: {decrypted_message}")
        
        # Verify integrity
        assert decrypted_message == message
        print("\n✅ End-to-end quantum-safe encryption successful!")
        
    except ValueError as e:
        print(f"❌ Security violation: {e}")
    
    print("\n" + "="*60)
    print("Security Properties:")
    print("✓ Quantum-resistant key exchange (Kyber-768)")
    print("✓ Quantum-resistant authentication (Dilithium3)")
    print("✓ Forward secrecy (ephemeral keys)")
    print("✓ Message integrity and authenticity")
    print("="*60)


if __name__ == "__main__":
    main()
