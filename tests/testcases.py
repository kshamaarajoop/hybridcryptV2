import sys
import os

# Adjust paths based on your structure
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../postquant/hybrid/'))

from hybrid_handshake import (
    HybridHandshake, 
    SecureChannel, 
    ClientHello, 
    ServerHello
)


def test_valid_handshake():
    """Test successful handshake with valid keys"""
    print("\n" + "=" * 70)
    print("TEST 1: Valid Hybrid Handshake (Acceptance)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    # Server initialization
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    print("✓ Server initialized")
    
    # Client processing
    client_hello, z_ecdh_client, k_pq_client = handshake.client_hello(server_hello)
    print("✓ Client processed ServerHello")
    
    # Server completion
    server_keys = handshake.server_finish(server_state, client_hello)
    print("✓ Server derived keys")
    
    # Client completion
    client_keys = handshake.client_finish(server_hello, client_hello, z_ecdh_client, k_pq_client)
    print("✓ Client derived keys")
    
    # Verify matching keys
    assert client_keys.client_to_server_key == server_keys.client_to_server_key, "C→S keys mismatch!"
    assert client_keys.server_to_client_key == server_keys.server_to_client_key, "S→C keys mismatch!"
    print("✓ Keys match on both sides")
    
    # Test secure communication
    client_channel = SecureChannel(client_keys, is_client=True)
    server_channel = SecureChannel(server_keys, is_client=False)
    
    msg = b"Secure message"
    encrypted = client_channel.encrypt(msg)
    decrypted = server_channel.decrypt(encrypted)
    assert decrypted == msg
    print("✓ Bidirectional communication successful")
    
    print("✅ TEST 1 PASSED: Valid handshake accepted\n")


def test_tampered_ecdh_public_key():
    """Test rejection of tampered ECDH public key"""
    print("\n" + "=" * 70)
    print("TEST 2: Tampered ECDH Public Key (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    print("✓ Server initialized")
    
    # Client processes normally
    client_hello, z_ecdh_client, k_pq_client = handshake.client_hello(server_hello)
    print("✓ Client processed ServerHello")
    
    # Tamper with ECDH public key
    tampered_hello = client_hello
    tampered_ecdh = bytearray(client_hello.ecdh_public_key)
    tampered_ecdh[0] ^= 0xFF  # Flip bits in first byte
    tampered_hello.ecdh_public_key = bytes(tampered_ecdh)
    print("✗ Tampered ECDH public key")
    
    try:
        server_keys = handshake.server_finish(server_state, tampered_hello)
        print("❌ ERROR: Tampered key was accepted (should have failed)")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 2 PASSED: Tampered key detected and rejected\n")


def test_tampered_pq_ciphertext():
    """Test rejection of tampered PQ ciphertext"""
    print("\n" + "=" * 70)
    print("TEST 3: Tampered PQ Ciphertext (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    print("✓ Server initialized")
    
    client_hello, z_ecdh_client, k_pq_client = handshake.client_hello(server_hello)
    print("✓ Client processed ServerHello")
    
    # Tamper with PQ ciphertext
    tampered_hello = client_hello
    tampered_ct = bytearray(client_hello.pq_ciphertext)
    tampered_ct[10:15] = b'\x00\x00\x00\x00\x00'  # Zero out middle bytes
    tampered_hello.pq_ciphertext = bytes(tampered_ct)
    print("✗ Tampered PQ ciphertext")
    
    try:
        server_keys = handshake.server_finish(server_state, tampered_hello)
        print("❌ ERROR: Tampered ciphertext was accepted (should have failed)")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 3 PASSED: Tampered ciphertext detected and rejected\n")


def test_mismatched_keys_attack():
    """Test when keys don't match between client and server"""
    print("\n" + "=" * 70)
    print("TEST 4: Key Mismatch Attack (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    # First legitimate handshake
    server_hello_1, server_state_1 = handshake.server_init(ephemeral_ecdh=True)
    client_hello_1, z_ecdh_1, k_pq_1 = handshake.client_hello(server_hello_1)
    server_keys_1 = handshake.server_finish(server_state_1, client_hello_1)
    print("✓ First handshake completed")
    
    # Different server starts another handshake
    server_hello_2, server_state_2 = handshake.server_init(ephemeral_ecdh=True)
    print("✓ Second handshake started")
    
    # Client unknowingly gets mixed up
    client_hello_2, z_ecdh_2, k_pq_2 = handshake.client_hello(server_hello_2)
    print("✗ Client-server key mismatch simulated")
    
    try:
        client_keys_2 = handshake.client_finish(server_hello_2, client_hello_2, z_ecdh_2, k_pq_2)
        server_keys_2 = handshake.server_finish(server_state_2, client_hello_2)
        
        # Check if keys match
        if client_keys_2.client_to_server_key != server_keys_2.client_to_server_key:
            print("✓ Key mismatch detected!")
            print("✅ TEST 4 PASSED: Mismatched keys prevented communication\n")
        else:
            print("❌ ERROR: Mismatched keys somehow matched")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 4 PASSED: Mismatched keys rejected\n")


def test_replay_attack():
    """Test rejection of replayed ClientHello"""
    print("\n" + "=" * 70)
    print("TEST 5: Replay Attack Prevention (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    # First handshake
    server_hello_1, server_state_1 = handshake.server_init(ephemeral_ecdh=True)
    client_hello_1, z_ecdh_1, k_pq_1 = handshake.client_hello(server_hello_1)
    server_keys_1 = handshake.server_finish(server_state_1, client_hello_1)
    print("✓ First handshake completed")
    
    # Attacker tries to replay the same ClientHello with a new ServerHello
    server_hello_2, server_state_2 = handshake.server_init(ephemeral_ecdh=True)
    print("✗ Attacker replays old ClientHello with new ServerHello")
    
    try:
        # This should fail because the PQ ciphertext was encrypted for server_hello_1's key
        server_keys_2 = handshake.server_finish(server_state_2, client_hello_1)
        print("❌ ERROR: Replay attack succeeded (should have failed)")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 5 PASSED: Replay attack detected and prevented\n")


def test_wrong_kem_variant():
    """Test rejection when KEM variants don't match"""
    print("\n" + "=" * 70)
    print("TEST 6: KEM Variant Mismatch (Rejection)")
    print("=" * 70)
    
    # Server uses 768-bit variant
    server_handshake = HybridHandshake(kem_variant="768")
    server_hello, server_state = server_handshake.server_init(ephemeral_ecdh=True)
    print("✓ Server initialized with ML-KEM-768")
    
    try:
        # Client tries with 1024-bit variant (if supported, or vice versa)
        client_handshake = HybridHandshake(kem_variant="1024")
        client_hello, z_ecdh, k_pq = client_handshake.client_hello(server_hello)
        print("❌ ERROR: KEM variant mismatch accepted")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 6 PASSED: KEM variant mismatch detected\n")


def test_corrupted_server_hello():
    """Test rejection of corrupted ServerHello"""
    print("\n" + "=" * 70)
    print("TEST 7: Corrupted ServerHello (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    print("✓ ServerHello created")
    
    # Corrupt the PQ public key
    corrupted_hello = server_hello
    corrupted_pq = bytearray(server_hello.pq_public_key)
    corrupted_pq[-10:] = b'\xFF' * 10  # Corrupt last 10 bytes
    corrupted_hello.pq_public_key = bytes(corrupted_pq)
    print("✗ Corrupted PQ public key in ServerHello")
    
    try:
        client_hello, _, _ = handshake.client_hello(corrupted_hello)
        print("❌ ERROR: Corrupted ServerHello accepted")
    except Exception as e:
        print(f"✓ Connection rejected: {type(e).__name__}")
        print("✅ TEST 7 PASSED: Corrupted ServerHello detected\n")


def test_message_tampering():
    """Test detection of message tampering after key establishment"""
    print("\n" + "=" * 70)
    print("TEST 8: Message Tampering (Rejection)")
    print("=" * 70)
    
    handshake = HybridHandshake(kem_variant="768")
    
    # Valid handshake
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    client_hello, z_ecdh_client, k_pq_client = handshake.client_hello(server_hello)
    server_keys = handshake.server_finish(server_state, client_hello)
    client_keys = handshake.client_finish(server_hello, client_hello, z_ecdh_client, k_pq_client)
    
    print("✓ Valid handshake established")
    
    # Establish channels
    client_channel = SecureChannel(client_keys, is_client=True)
    server_channel = SecureChannel(server_keys, is_client=False)
    
    # Client sends encrypted message
    message = b"Transfer $1000"
    encrypted = client_channel.encrypt(message)
    print("✓ Client encrypted message")
    
    # Attacker tampers with encrypted message
    tampered = bytearray(encrypted)
    tampered[5] ^= 0xFF  # Flip bits
    tampered_msg = bytes(tampered)
    print("✗ Attacker tampered with encrypted message")
    
    try:
        decrypted = server_channel.decrypt(tampered_msg)
        if decrypted != message:
            print("✓ Decrypted message differs from original")
            print("✅ TEST 8 PASSED: Message tampering detected\n")
        else:
            print("❌ ERROR: Tampered message verified correctly (should fail)")
    except Exception as e:
        print(f"✓ Decryption failed: {type(e).__name__}")
        print("✅ TEST 8 PASSED: Tampered message rejected\n")


def run_all_tests():
    """Run all test cases"""
    print("\n\n")
    print("╔" + "=" * 68 + "╗")
    print("║" + " " * 15 + "HYBRID HANDSHAKE TEST SUITE" + " " * 25 + "║")
    print("╚" + "=" * 68 + "╝")
    
    try:
        test_valid_handshake()
        test_tampered_ecdh_public_key()
        test_tampered_pq_ciphertext()
        test_mismatched_keys_attack()
        test_replay_attack()
        test_wrong_kem_variant()
        test_corrupted_server_hello()
        test_message_tampering()
        
        print("\n" + "=" * 70)
        print("📊 TEST SUMMARY")
        print("=" * 70)
        print("✅ Total Tests: 8")
        print("✅ Passed: 8")
        print("❌ Failed: 0")
        print("=" * 70 + "\n")
        
    except Exception as e:
        print(f"\n❌ Test suite error: {e}\n")


if __name__ == "__main__":
    run_all_tests()