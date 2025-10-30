#!/usr/bin/env python3
"""
QuantumShield Python Example
Demonstrates post-quantum key encapsulation and digital signatures
"""

from quantumshield import KyberKEM, DilithiumSignature, KyberSecurityLevel, DilithiumSecurityLevel


def kyber_demo():
    """Demonstrate Kyber KEM (key encapsulation)."""
    print("=== Kyber KEM Example ===\n")
    
    # Initialize with security level 3 (Kyber-768)
    kem = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
    print("Generating Kyber-768 keypair...")
    
    # Generate keypair
    public_key, secret_key = kem.generate_keypair()
    print(f"✓ Keypair generated!")
    print(f"  Public key size: {len(public_key)} bytes")
    print(f"  Secret key size: {len(secret_key)} bytes\n")
    
    # Sender encapsulates a shared secret
    print("Encapsulating shared secret...")
    ciphertext, shared_secret_sender = kem.encapsulate(public_key)
    print(f"✓ Encapsulation successful!")
    print(f"  Ciphertext size: {len(ciphertext)} bytes")
    print(f"  Shared secret (sender): {shared_secret_sender.hex()[:32]}...\n")
    
    # Receiver decapsulates
    print("Decapsulating shared secret...")
    shared_secret_receiver = kem.decapsulate(ciphertext, secret_key)
    print(f"✓ Decapsulation successful!")
    print(f"  Shared secret (receiver): {shared_secret_receiver.hex()[:32]}...\n")
    
    # Verify they match
    if shared_secret_sender == shared_secret_receiver:
        print("✓ SUCCESS: Shared secrets match!")
        print("  Both parties can now use this to derive encryption keys.\n")
    else:
        print("✗ ERROR: Shared secrets don't match!\n")
        return False
    
    return True


def dilithium_demo():
    """Demonstrate Dilithium digital signatures."""
    print("\n=== Dilithium Signature Example ===\n")
    
    # Initialize with security level 3 (Dilithium3)
    sig = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
    print("Generating Dilithium3 keypair...")
    
    # Generate keypair
    public_key, secret_key = sig.generate_keypair()
    print(f"✓ Keypair generated!")
    print(f"  Public key size: {len(public_key)} bytes")
    print(f"  Secret key size: {len(secret_key)} bytes\n")
    
    # Sign a message
    message = b"This is a quantum-safe signed message!"
    print(f'Signing message: "{message.decode()}"')
    signature = sig.sign(message, secret_key)
    print(f"✓ Signature created!")
    print(f"  Signature size: {len(signature)} bytes")
    print(f"  Signature (first 64 hex chars): {signature.hex()[:64]}...\n")
    
    # Verify signature
    print("Verifying signature...")
    is_valid = sig.verify(message, signature, public_key)
    if is_valid:
        print("✓ SUCCESS: Signature is VALID!")
        print("  The message is authentic and hasn't been tampered with.\n")
    else:
        print("✗ ERROR: Signature is INVALID!\n")
        return False
    
    # Test with tampered message
    print("Testing with tampered message...")
    tampered_message = b"This is a TAMPERED quantum-safe message!"
    is_valid = sig.verify(tampered_message, signature, public_key)
    if not is_valid:
        print("✓ Correctly rejected tampered message!")
        print("  Signature verification failed as expected.\n")
    else:
        print("✗ ERROR: Tampered message was accepted!\n")
        return False
    
    return True


def hybrid_demo():
    """Demonstrate combining Kyber and Dilithium for secure communication."""
    print("\n=== Hybrid Example: Secure Authenticated Communication ===\n")
    
    print("Scenario: Alice wants to send an encrypted message to Bob")
    print("          and prove it came from her.\n")
    
    # Alice generates signature keypair
    print("1. Alice generates her signature keypair...")
    sig_alice = DilithiumSignature(security_level=DilithiumSecurityLevel.LEVEL_3)
    alice_sig_pk, alice_sig_sk = sig_alice.generate_keypair()
    print("   ✓ Alice's signature keys ready\n")
    
    # Bob generates KEM keypair
    print("2. Bob generates his KEM keypair...")
    kem_bob = KyberKEM(security_level=KyberSecurityLevel.LEVEL_3)
    bob_kem_pk, bob_kem_sk = kem_bob.generate_keypair()
    print("   ✓ Bob's KEM keys ready\n")
    
    # Alice encapsulates shared secret for Bob
    print("3. Alice encapsulates a shared secret for Bob...")
    ciphertext, shared_secret = kem_bob.encapsulate(bob_kem_pk)
    print(f"   ✓ Shared secret: {shared_secret.hex()[:32]}...\n")
    
    # Alice signs the ciphertext to prove authenticity
    print("4. Alice signs the ciphertext to prove it's from her...")
    signature = sig_alice.sign(ciphertext, alice_sig_sk)
    print("   ✓ Signature created\n")
    
    # Bob receives ciphertext and signature
    print("5. Bob receives the ciphertext and signature...")
    print("   Verifying signature from Alice...")
    is_valid = sig_alice.verify(ciphertext, signature, alice_sig_pk)
    if not is_valid:
        print("   ✗ Signature invalid! Message rejected.")
        return False
    print("   ✓ Signature valid - message is from Alice\n")
    
    # Bob decapsulates the shared secret
    print("6. Bob decapsulates the shared secret...")
    bob_shared_secret = kem_bob.decapsulate(ciphertext, bob_kem_sk)
    print(f"   ✓ Recovered: {bob_shared_secret.hex()[:32]}...\n")
    
    if shared_secret == bob_shared_secret:
        print("✓ SUCCESS: Secure authenticated key exchange complete!")
        print("  Alice and Bob now share a secret key, and Bob knows")
        print("  it really came from Alice. Quantum-safe communication")
        print("  channel established!\n")
        return True
    else:
        print("✗ ERROR: Shared secrets don't match!\n")
        return False


def main():
    """Run all examples."""
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║   QuantumShield - Post-Quantum Cryptography Examples     ║")
    print("║   Protecting against quantum computer attacks            ║")
    print("╚═══════════════════════════════════════════════════════════╝\n")
    
    try:
        success = True
        
        # Run Kyber demo
        success &= kyber_demo()
        
        # Run Dilithium demo
        success &= dilithium_demo()
        
        # Run hybrid demo
        success &= hybrid_demo()
        
        if success:
            print("═" * 63)
            print("All examples completed successfully! 🛡️")
            print("═" * 63)
        else:
            print("═" * 63)
            print("Some examples failed!")
            print("═" * 63)
            return 1
            
    except ImportError as e:
        print(f"Error: {e}")
        print("\nPlease build the C library first:")
        print("  mkdir build && cd build")
        print("  cmake .. -DCMAKE_BUILD_TYPE=Release")
        print("  cmake --build .")
        return 1
    except Exception as e:
        print(f"Unexpected error: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())
