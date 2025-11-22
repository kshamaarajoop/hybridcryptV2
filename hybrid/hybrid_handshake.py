#ECDH+KEM Hybrid implementation
import postquantume as mlkem
import os
import hashlib
import hmac
from typing import Tuple, Optional
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

@dataclass
class ServerHello:
    '''Server Initial Message'''
    ecdh_group_id: str
    pq_public_key: bytes                    # ← Moved before optional field
    ecdh_public_key: bytes = None           # ← Optional field last

@dataclass
class ClientHello:
    '''Client Initial Message'''
    ecdh_public_key: bytes
    pq_ciphertext: bytes

@dataclass
class SessionKeys:
    '''Derived Session Keys for both the directions(client and Server)'''
    client_to_server_key: bytes
    server_to_client_key: bytes
    client_to_server_nonce_base: bytes       # ← Fixed: was "nonce"
    server_to_client_nonce_base: bytes       # ← Fixed: was "nonce"

class HybridHandshake:
    '''Hybrid Handshake Implementation combining ECDH and Post-Quantum KEM
    forward secrecy(eph ecdh) and quantum resistance(ml-kem).
    algobinding to prevent downgrade attacks.
    '''
    
    PROTOCOL_ID = b'HybridECDH-MLKEM-v1'
    
    def __init__(self, kem_variant: str = "768"):
        '''Initialize Hybrid Handshake with specified KEM variant.
        
        Args:
            kem_variant (str): Variant of the ML-KEM to use. Default is "768"  ("512", "768", or "1024").
        '''
        self.kem_variant = kem_variant
        if kem_variant == "512":
            self.kem_keygen = mlkem.keygen_512              # ← Fixed: was slef
            self.kem_encaps = mlkem.encaps_512
            self.kem_decaps = mlkem.decaps_512
        elif kem_variant == "768":
            self.kem_keygen = mlkem.keygen_768
            self.kem_encaps = mlkem.encaps_768
            self.kem_decaps = mlkem.decaps_768
        elif kem_variant == "1024":
            self.kem_keygen = mlkem.keygen_1024
            self.kem_encaps = mlkem.encaps_1024
            self.kem_decaps = mlkem.decaps_1024
        else:
            raise ValueError("Unsupported KEM variant. Choose from '512', '768', or '1024'.")
    
    #=====================================================================================
    #  Server Side Operations
    #=====================================================================================
    def server_init(self, ephemeral_ecdh: bool = True) -> Tuple[ServerHello, dict]:
        '''Server initializes the handshake by generating its ECDH and KEM key pairs.
        
        Args:
            ephemeral_ecdh (bool): Whether to use ephemeral ECDH keys. Default is True.
        Returns:
            (ServerHello message, server_state dict )
        '''

        #post quantum KEM keypair
        pq_pk, pq_sk = self.kem_keygen()

        #ECDH keypair
        if ephemeral_ecdh:
            ecdh_sk = x25519.X25519PrivateKey.generate()
            ecdh_pk = ecdh_sk.public_key()
            ecdh_pk_bytes = ecdh_pk.public_bytes_raw()
        else:
            ecdh_sk = None
            ecdh_pk_bytes = None
            
        serverHello = ServerHello(
            ecdh_group_id="X25519",
            pq_public_key=pq_pk,                          # ← Fixed: moved up
            ecdh_public_key=ecdh_pk_bytes if ephemeral_ecdh else None
        )
        server_state = {
            "pq_sk": pq_sk,
            "pq_pk": pq_pk,
            "ecdh_sk": ecdh_sk if ephemeral_ecdh else None,
            "ecdh_pk_bytes": ecdh_pk_bytes,               # ← Fixed: added quotes
            "serverHello": serverHello                    # ← Fixed: added quotes
        }
        return serverHello, server_state
    
    def server_finish(self, server_state: dict, client_hello: ClientHello) -> SessionKeys:
        '''Server processes ClientHello and derives session keys.

        Args:
            server_state (dict): State information from server_init
            client_hello (ClientHello): ClientHello message from client

        Returns:
            SessionKeys for secure communication.
        '''
        #computing shared ECDH secret
        client_ecdh_pk = x25519.X25519PublicKey.from_public_bytes(client_hello.ecdh_public_key)
        z_ecdh = server_state["ecdh_sk"].exchange(client_ecdh_pk)
        
        #decapsulating pq shared secret
        try:
            z_pq = self.kem_decaps(server_state["pq_sk"], client_hello.pq_ciphertext)
        except Exception as e:
            raise ValueError("KEM DECAPSULATION FAILED") from e
        
        #deriving session keys
        context = self._build_context(
            server_hello=server_state["serverHello"],
            client_hello=client_hello
        )
        return self._derive_session_keys(z_ecdh, z_pq, context)

    #=====================================================================================
    #  Client Side Operations
    #=====================================================================================
    def client_hello(self, server_hello: ServerHello) -> Tuple[ClientHello, bytes, bytes]:
        '''Client processes ServerHello and generates its ECDH key pair and KEM ciphertext.

        Args:
            server_hello (ServerHello): ServerHello message from server

        Returns:
            (ClientHello message, z_ecdh, z_pq) for key derivation. 
        '''
        #generating ECDH keypair
        client_ecdh_sk = x25519.X25519PrivateKey.generate()
        client_ecdh_pk = client_ecdh_sk.public_key()                    # ← Fixed
        client_ecdh_pk_bytes = client_ecdh_pk.public_bytes_raw()        # ← Fixed

        #2. Compute ECDH shared secret
        if server_hello.ecdh_public_key:
            server_ecdh_pk = x25519.X25519PublicKey.from_public_bytes(server_hello.ecdh_public_key)
            z_ecdh = client_ecdh_sk.exchange(server_ecdh_pk)
        else:
            raise ValueError("ServerHello does not contain ECDH public key.")

        #encapsulating pq shared secret
         # FIX: Convert bytes to list[int] for encaps_768
        pq_pk_list = list(server_hello.pq_public_key) if isinstance(server_hello.pq_public_key, bytes) else server_hello.pq_public_key
        pq_ciphertext, z_pq = self.kem_encaps(pq_pk_list)
        
        if isinstance(z_pq, list):                     # ← FIX
            z_pq = bytes(z_pq)

        client_hello = ClientHello(
            ecdh_public_key=client_ecdh_pk_bytes,                      # ← Fixed
            pq_ciphertext=pq_ciphertext
        )
        return client_hello, z_ecdh, z_pq
    
    def client_finish(self, server_hello: ServerHello, client_hello: ClientHello, z_ecdh: bytes, k_pq: bytes) -> SessionKeys:
        '''Client derives session keys after sending Client Hello
        Args:
            server_hello (ServerHello): ServerHello message from server
            client_hello (ClientHello): ClientHello message from client
            z_ecdh (bytes): ECDH shared secret
            k_pq (bytes): KEM shared secret
        Returns:
            SessionKeys for secure communication.
        '''
        context = self._build_context(
            server_hello=server_hello,
            client_hello=client_hello
        )
        return self._derive_session_keys(z_ecdh, k_pq, context)
    
    #=====================================================================================
    #  Key Derivation and Context Building
    #=====================================================================================
    def _build_context(self, server_hello: ServerHello, client_hello: ClientHello) -> bytes:
        '''Builds the context for key derivation from handshake messages.
        
        Args:
            server_hello (ServerHello): ServerHello message
            client_hello (ClientHello): ClientHello message
        Returns:
            bytes: Context for key derivation
        '''
        def ensure_bytes(val):
            if isinstance(val, list):
                return bytes(val)
            elif val is None:
                return b""
            return val
        
        context_parts = [
            self.PROTOCOL_ID,
            b"x25519",
            f"ml-kem-{self.kem_variant}".encode(),
            ensure_bytes(server_hello.pq_public_key),      # ← Convert if needed
            ensure_bytes(server_hello.ecdh_public_key),     # ← Convert if needed
            ensure_bytes(client_hello.ecdh_public_key),     # ← Convert if needed
            ensure_bytes(client_hello.pq_ciphertext)        # ← Convert if needed
        ]
        return b"||".join(context_parts)
    
    def _derive_session_keys(self, z_ecdh: bytes, z_pq: bytes, context: bytes) -> SessionKeys:
        '''Derives session keys using HKDF from combined shared secrets and context.'''
        # Combine shared secrets
        if isinstance(z_ecdh, list):                      # ← FIX
            z_ecdh = bytes(z_ecdh)
        if isinstance(z_pq, list):                        # ← FIX
            z_pq = bytes(z_pq)
        ikm = z_ecdh + z_pq
        salt = hashlib.sha256(context).digest()
        hkdf = HKDF(
            algorithm=hashes.SHA256(),                      # ← Fixed: was sha256()
            length=32,
            salt=salt,
            info=b"hybrid handshake v1"
        )
        hybrid_secret = hkdf.derive(ikm)
        
        def expand(info: bytes, length: int = 32) -> bytes:
            expand_hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=length,
                salt=None,
                info=info
            )
            return expand_hkdf.derive(hybrid_secret)
        
        return SessionKeys(
            client_to_server_key=expand(b"client->server aead key"),
            server_to_client_key=expand(b"server->client aead key"),
            client_to_server_nonce_base=expand(b"client->server nonce", 12),
            server_to_client_nonce_base=expand(b"server->client nonce", 12)
        )


class SecureChannel:
    """AEAD-based secure channel using derived session keys"""
    
    def __init__(self, keys: SessionKeys, is_client: bool):
        self.is_client = is_client
        if is_client:
            self.send_key = keys.client_to_server_key
            self.recv_key = keys.server_to_client_key               # ← Fixed: was recv_kev
            self.send_nonce_base = keys.client_to_server_nonce_base
            self.recv_nonce_base = keys.server_to_client_nonce_base
        else:
            self.send_key = keys.server_to_client_key
            self.recv_key = keys.client_to_server_key
            self.send_nonce_base = keys.server_to_client_nonce_base
            self.recv_nonce_base = keys.client_to_server_nonce_base
        
        self.send_cipher = AESGCM(self.send_key)
        self.recv_cipher = AESGCM(self.recv_key)
        self.send_seq = 0                                           # ← Fixed: was send_counter
        self.recv_seq = 0                                           # ← Fixed: was recv_counter
    
    def _make_nonce(self, base: bytes, seq: int) -> bytes:        # ← Fixed: was byets
        '''Create nonce by combining base and sequence number'''
        seq_bytes = seq.to_bytes(8, 'big')
        nonce = bytearray(base)
        for i in range(8):
            nonce[4+i] ^= seq_bytes[i]
        return bytes(nonce)
    
    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        '''Encryption and authentication of data'''
        self.send_seq += 1                                           # ← Fixed: was send_counter
        nonce = self._make_nonce(self.send_nonce_base, self.send_seq)
        ciphertext = self.send_cipher.encrypt(nonce, plaintext, associated_data)  # ← Fixed: was encpryt
        return self.send_seq.to_bytes(8, 'big') + ciphertext
    
    def decrypt(self, ciphertext_with_seq: bytes, associated_data: bytes = b"") -> bytes:  # ← Fixed parameter name
        '''Decryption and authentication of data'''
        if len(ciphertext_with_seq) < 8:                           # ← Fixed: was data
            raise ValueError("Ciphertext too short")
        seq_received = int.from_bytes(ciphertext_with_seq[:8], 'big')  # ← Fixed: typo
        ciphertext = ciphertext_with_seq[8:]
        
        if seq_received != self.recv_seq + 1:                      # ← Fixed: was sel
            raise ValueError(f"Sequence mismatch: expected {self.recv_seq + 1}, got {seq_received}")
        
        nonce = self._make_nonce(self.recv_nonce_base, seq_received)
        self.recv_seq = seq_received
        return self.recv_cipher.decrypt(nonce, ciphertext, associated_data)

        
def example_handshake():                                           
    """Demonstrate complete hybrid handshake"""
    print("=" * 70)
    print("Hybrid ECDH + ML-KEM-768 Handshake Example")
    print("=" * 70)
    
    # Initialize handshake
    handshake = HybridHandshake(kem_variant="768")
    
    # === SERVER SIDE ===
    print("\n1. Server: Generate keys and create ServerHello")
    server_hello, server_state = handshake.server_init(ephemeral_ecdh=True)
    print(f"   ✓ PQ public key: {len(server_hello.pq_public_key)} bytes")
    print(f"   ✓ ECDH public key: {len(server_hello.ecdh_public_key)} bytes")
    
    # === CLIENT SIDE ===
    print("\n2. Client: Process ServerHello and create ClientHello")
    client_hello, z_ecdh_client, k_pq_client = handshake.client_hello(server_hello)
    print(f"   ✓ ECDH public key: {len(client_hello.ecdh_public_key)} bytes")
    print(f"   ✓ PQ ciphertext: {len(client_hello.pq_ciphertext)} bytes")
    print(f"   ✓ ECDH secret: {z_ecdh_client.hex()[:32]}...")
    print(f"   ✓ PQ secret: {k_pq_client.hex()[:32]}...")
    
    # === SERVER FINISHES ===
    print("\n3. Server: Process ClientHello and derive keys")
    server_keys = handshake.server_finish(server_state, client_hello)
    print(f"   ✓ Client->Server key: {server_keys.client_to_server_key.hex()[:32]}...")
    print(f"   ✓ Server->Client key: {server_keys.server_to_client_key.hex()[:32]}...")
    
    # === CLIENT FINISHES ===
    print("\n4. Client: Derive keys")
    client_keys = handshake.client_finish(server_hello, client_hello, z_ecdh_client, k_pq_client)
    print(f"   ✓ Client->Server key: {client_keys.client_to_server_key.hex()[:32]}...")
    print(f"   ✓ Server->Client key: {client_keys.server_to_client_key.hex()[:32]}...")
    
    # === VERIFY ===
    print("\n5. Verification")
    assert client_keys.client_to_server_key == server_keys.client_to_server_key
    assert client_keys.server_to_client_key == server_keys.server_to_client_key
    print("   ✓ Both sides derived identical keys!")
    
    # === SECURE CHANNEL ===
    print("\n6. Establish secure channels")
    client_channel = SecureChannel(client_keys, is_client=True)
    server_channel = SecureChannel(server_keys, is_client=False)
    
    # Client sends message
    message = b"Hello from client!"
    encrypted = client_channel.encrypt(message)
    print(f"   ✓ Client encrypted: {len(encrypted)} bytes")
    
    # Server receives and decrypts
    decrypted = server_channel.decrypt(encrypted)
    assert decrypted == message
    print(f"   ✓ Server decrypted: {decrypted.decode()}")
    
    # Server responds
    response = b"Hello from server!"
    encrypted_response = server_channel.encrypt(response)
    decrypted_response = client_channel.decrypt(encrypted_response)
    assert decrypted_response == response
    print(f"   ✓ Bidirectional communication working!")
    
    print("\n" + "=" * 70)
    print("✅ Hybrid handshake complete!")
    print("=" * 70)

if __name__ == "__main__":
    example_handshake()