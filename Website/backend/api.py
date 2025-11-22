from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import uuid
import sys
import os
import logging

# Adjust paths based on your structure
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../postquant/hybrid/'))

from hybrid_handshake import (
    HybridHandshake, 
    SecureChannel, 
    ClientHello, 
    ServerHello
)

app = FastAPI(
    title="Hybrid ECDH + ML-KEM API",
    version="1.0.0",
    description="Quantum-resistant cryptographic handshake API"
)

# CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ============================================================================
#  Models
# ============================================================================

class ServerHelloResponse(BaseModel):
    ecdh_group_id: str
    pq_public_key: str  # hex
    ecdh_public_key: str  # hex

class ClientHelloRequest(BaseModel):
    server_hello: ServerHelloResponse

class ClientHelloResponse(BaseModel):
    ecdh_public_key: str
    pq_ciphertext: str
    z_ecdh: str
    k_pq: str

class EncryptRequest(BaseModel):
    message: str
    associated_data: Optional[str] = ""

class EncryptResponse(BaseModel):
    encrypted: str
    length: int

class DecryptRequest(BaseModel):
    ciphertext: str
    associated_data: Optional[str] = ""

class DecryptResponse(BaseModel):
    message: str
    length: int

class SessionInfo(BaseModel):
    session_id: str
    handshake_complete: bool
    active: bool

# ============================================================================
#  Session Management
# ============================================================================
def to_hex(x):
    """Convert bytes or list[int] to hex string."""
    if x is None:
        return None
    if isinstance(x, list):
        return bytes(x).hex()
    return x.hex()

sessions = {}

def get_session(session_id: str = Header(None, alias="X-Session-ID")):
    """Dependency to require valid session"""
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=401, detail="Invalid or missing session")
    return sessions[session_id]

class SessionManager:
    @staticmethod
    def create():
        session_id = str(uuid.uuid4())
        sessions[session_id] = {
            'created_at': __import__('time').time(),
            'keys_derived': False,
            'server_state': None,
            'client_hello': None,
            'server_hello': None,
            'z_ecdh': None,
            'z_pq': None,
            'server_channel': None,
            'client_channel': None
        }
        return session_id
    
    @staticmethod
    def delete(session_id: str):
        if session_id in sessions:
            del sessions[session_id]

handshake = HybridHandshake(kem_variant="768")

# ============================================================================
#  Handshake Endpoints
# ============================================================================

@app.post("/api/v1/handshake/server-hello")
def server_hello():
    """
    Step 1: Server generates keys and sends ServerHello
    
    Returns session_id to use for subsequent requests
    """
    try:
        server_hello_msg, server_state = handshake.server_init(ephemeral_ecdh=True)
        
        session_id = SessionManager.create()
        sessions[session_id]['server_state'] = server_state
        
        return {
            "session_id": session_id,
            "server_hello": {
                "ecdh_group_id": server_hello_msg.ecdh_group_id,
                "pq_public_key": bytes(server_hello_msg.pq_public_key).hex() if server_hello_msg.pq_public_key else None,
                "ecdh_public_key": server_hello_msg.ecdh_public_key.hex() if server_hello_msg.ecdh_public_key else None
            }
        }

    except Exception as e:
        logger.error(f"ServerHello failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/handshake/client-hello", response_model=ClientHelloResponse)
def client_hello_endpoint(
    request: ClientHelloRequest,
    session_id: str = Header(None, alias="X-Session-ID")
):
    """
    Step 2: Client processes ServerHello and sends ClientHello
    """
    # Validate session FIRST
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=401, detail="Invalid session")
    
    session = sessions[session_id]

    try:
        server_hello_data = request.server_hello
        server_hello_msg = ServerHello(
            ecdh_group_id=server_hello_data.ecdh_group_id,
            pq_public_key=bytes.fromhex(server_hello_data.pq_public_key),
            ecdh_public_key=bytes.fromhex(server_hello_data.ecdh_public_key)
        )
        
        client_hello_msg, z_ecdh, z_pq = handshake.client_hello(server_hello_msg)
        
        # Store in session
        session['z_ecdh'] = z_ecdh
        session['z_pq'] = z_pq
        session['client_hello'] = client_hello_msg
        session['server_hello'] = server_hello_msg
        
        # Convert pq_ciphertext safely (may be list[int] or bytes)
        pq_ct_hex = bytes(client_hello_msg.pq_ciphertext).hex() if isinstance(client_hello_msg.pq_ciphertext, list) else client_hello_msg.pq_ciphertext.hex()
        
        return {
            'ecdh_public_key': client_hello_msg.ecdh_public_key.hex(),
            'pq_ciphertext': pq_ct_hex,
            'z_ecdh': z_ecdh.hex(),
            'k_pq': z_pq.hex(),
        }
    except Exception as e:
        logger.error(f"ClientHello failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/handshake/finish")
def finish_handshake(session: dict = Depends(get_session)):
    """
    Step 3: Complete handshake and establish secure channels
    """
    try:
        server_keys = handshake.server_finish(
            session['server_state'],
            session['client_hello']
        )
        
        client_keys = handshake.client_finish(
            session['server_hello'],
            session['client_hello'],
            session['z_ecdh'],
            session['z_pq']
        )
        
        if (client_keys.client_to_server_key != server_keys.client_to_server_key or
            client_keys.server_to_client_key != server_keys.server_to_client_key):
            raise ValueError("Key derivation mismatch")
        
        session['server_channel'] = SecureChannel(server_keys, is_client=False)
        session['client_channel'] = SecureChannel(client_keys, is_client=True)
        session['keys_derived'] = True
        
        return {
            'status': 'handshake_complete',
            'channel_ready': True,
            'client_to_server_key': to_hex(server_keys.client_to_server_key),
            'server_to_client_key': to_hex(server_keys.server_to_client_key),
            'client_to_server_nonce_base': to_hex(getattr(server_keys, 'client_to_server_nonce_base', None)),
            'server_to_client_nonce_base': to_hex(getattr(server_keys, 'server_to_client_nonce_base', None)),
        }

    except Exception as e:
        logger.error(f"Handshake finish failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================================================
#  Secure Communication Endpoints
# ============================================================================

@app.post("/api/v1/secure/send", response_model=EncryptResponse)
def send_secure(
    request: EncryptRequest,
    session: dict = Depends(get_session)
):
    """Encrypt and send message through secure channel"""
    try:
        if not session.get('keys_derived'):
            raise HTTPException(status_code=400, detail="Handshake not complete")
        
        message = request.message.encode()
        assoc_data = (request.associated_data or "").encode()
        
        encrypted = session['server_channel'].encrypt(message, assoc_data)
        
        return {
            'encrypted': encrypted.hex(),
            'length': len(encrypted)
        }
    except Exception as e:
        logger.error(f"Encryption failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/secure/receive", response_model=DecryptResponse)
def receive_secure(
    request: DecryptRequest,
    session: dict = Depends(get_session)
):
    """Decrypt and receive message from secure channel"""
    try:
        if not session.get('keys_derived'):
            raise HTTPException(status_code=400, detail="Handshake not complete")
        
        ciphertext = bytes.fromhex(request.ciphertext)
        assoc_data = (request.associated_data or "").encode()
        
        plaintext = session['client_channel'].decrypt(ciphertext, assoc_data)
        
        return {
            'message': plaintext.decode(),
            'length': len(plaintext)
        }
    except Exception as e:
        logger.error(f"Decryption failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================================================
#  Session Management Endpoints
# ============================================================================

@app.get("/api/v1/session/status", response_model=SessionInfo)
def session_status(
    session_id: str = Header(None, alias="X-Session-ID")
):
    """Check session status"""
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=401, detail="Invalid session")
    
    session = sessions[session_id]
    return {
        'session_id': session_id,
        'handshake_complete': session.get('keys_derived', False),
        'active': True
    }

@app.post("/api/v1/session/close")
def close_session(session_id: str = Header(None, alias="X-Session-ID")):
    """Close and cleanup session"""
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=401, detail="Invalid session")
    
    SessionManager.delete(session_id)
    return {'status': 'session_closed'}

# ============================================================================
#  Health and Info
# ============================================================================

@app.get("/api/v1/health")
def health():
    """Health check"""
    return {
        'status': 'healthy',
        'version': '1.0.0',
        'kem_variant': '768'
    }

@app.get("/api/v1/info")
def info():
    """API information"""
    return {
        'name': 'Hybrid ECDH + ML-KEM API',
        'version': '1.0.0',
        'endpoints': {
            'handshake': [
                'POST /api/v1/handshake/server-hello',
                'POST /api/v1/handshake/client-hello',
                'POST /api/v1/handshake/finish'
            ],
            'communication': [
                'POST /api/v1/secure/send',
                'POST /api/v1/secure/receive'
            ],
            'session': [
                'GET /api/v1/session/status',
                'POST /api/v1/session/close'
            ]
        }
    }

@app.get("/docs")
def swagger_docs():
    """Auto-generated API documentation"""
    pass

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)