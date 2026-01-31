from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from fido2.server import Fido2Server
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    AttestedCredentialData,
    AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse,
    RegistrationResponse,
    AuthenticationResponse,
)
from sqlalchemy import create_engine, Column, String, LargeBinary, Integer
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os
import base64
import secrets

app = FastAPI(title="FIDO2 Demo")

# Database setup
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://fido2user:fido2pass@localhost:5432/fido2db")
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(LargeBinary, unique=True, nullable=False)
    username = Column(String(255), unique=True, nullable=False)
    credential_data = Column(LargeBinary, nullable=True)  # Full AttestedCredentialData as bytes
    sign_count = Column(Integer, default=0)


# Create tables
Base.metadata.create_all(bind=engine)

# FIDO2 Server setup
rp = PublicKeyCredentialRpEntity(id="localhost", name="FIDO2 Demo")
server = Fido2Server(rp, verify_origin=lambda origin: origin == "http://localhost:8000")

# In-memory challenge storage (for demo purposes)
challenges = {}


class RegisterStartRequest(BaseModel):
    username: str


class RegisterCompleteRequest(BaseModel):
    username: str
    attestation: dict


class AuthStartRequest(BaseModel):
    username: str


class AuthCompleteRequest(BaseModel):
    username: str
    assertion: dict


def encode_bytes(data) -> str:
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def decode_bytes(data: str) -> bytes:
    # Add padding if needed
    padding = 4 - len(data) % 4
    if padding != 4:
        data += '=' * padding
    return base64.urlsafe_b64decode(data)


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.post("/api/register/start")
async def register_start(request: RegisterStartRequest):
    db = SessionLocal()
    try:
        # Check if user already exists with credentials
        existing_user = db.query(User).filter(User.username == request.username).first()
        
        if existing_user and existing_user.credential_id:
            raise HTTPException(status_code=400, detail="Uživatel již existuje a má registrované přihlašovací údaje")
        
        # Create or get user
        if not existing_user:
            user_id = secrets.token_bytes(32)
            existing_user = User(user_id=user_id, username=request.username)
            db.add(existing_user)
            db.commit()
        
        user = PublicKeyCredentialUserEntity(
            id=existing_user.user_id,
            name=request.username,
            display_name=request.username,
        )
        
        # Get existing credentials (empty for new user)
        credentials = []
        
        # Create registration options
        registration_data, state = server.register_begin(
            user,
            credentials,
            user_verification="discouraged",
        )
        
        # Store challenge
        challenges[request.username] = state
        
        # Convert to JSON-serializable format
        options = registration_data["publicKey"]
        
        # Handle both dict and object access (fido2 library version compatibility)
        rp_data = options["rp"]
        user_data = options["user"]
        
        rp_id = rp_data["id"] if isinstance(rp_data, dict) else rp_data.id
        rp_name = rp_data["name"] if isinstance(rp_data, dict) else rp_data.name
        user_id_val = user_data["id"] if isinstance(user_data, dict) else user_data.id
        user_name = user_data["name"] if isinstance(user_data, dict) else user_data.name
        user_display_name = user_data.get("displayName", user_data.get("display_name", user_name)) if isinstance(user_data, dict) else user_data.display_name
        
        pub_key_params = []
        for p in options["pubKeyCredParams"]:
            if isinstance(p, dict):
                pub_key_params.append({"type": p["type"], "alg": p["alg"]})
            else:
                pub_key_params.append({"type": p.type, "alg": p.alg})
        
        # Challenge is already base64url encoded string from fido2 library
        challenge = options["challenge"] if isinstance(options["challenge"], str) else encode_bytes(options["challenge"])
        
        response = {
            "publicKey": {
                "rp": {"id": rp_id, "name": rp_name},
                "user": {
                    "id": encode_bytes(user_id_val),
                    "name": user_name,
                    "displayName": user_display_name,
                },
                "challenge": challenge,
                "pubKeyCredParams": pub_key_params,
                "timeout": options.get("timeout", 60000),
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": True,
                    "userVerification": "discouraged",
                },
                "attestation": "none",
            }
        }
        
        return response
        
    finally:
        db.close()


@app.post("/api/register/complete")
async def register_complete(request: RegisterCompleteRequest):
    db = SessionLocal()
    try:
        if request.username not in challenges:
            raise HTTPException(status_code=400, detail="Registrace nebyla zahájena")
        
        state = challenges.pop(request.username)
        
        # Prepare credential data
        attestation = request.attestation
        
        client_data_json = decode_bytes(attestation["clientDataJSON"])
        attestation_object = decode_bytes(attestation["attestationObject"])
        
        # Get raw_id from attestation if available, otherwise use credential_id from state
        raw_id = decode_bytes(attestation.get("id", attestation.get("rawId", ""))) if attestation.get("id") or attestation.get("rawId") else b''
        
        # Create proper response objects
        attestation_response = AuthenticatorAttestationResponse(
            client_data=client_data_json,
            attestation_object=attestation_object,
        )
        
        registration_response = RegistrationResponse(
            raw_id=raw_id,
            response=attestation_response,
        )
        
        # Complete registration
        auth_data = server.register_complete(state, registration_response)
        
        # Save credential to database
        user = db.query(User).filter(User.username == request.username).first()
        if not user:
            raise HTTPException(status_code=400, detail="Uživatel nenalezen")
        
        # Store the full credential data as bytes (AttestedCredentialData inherits from bytes)
        user.credential_data = bytes(auth_data.credential_data)
        user.sign_count = 0
        db.commit()
        
        return {"status": "ok", "message": "Registrace úspěšná!"}
        
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        db.close()


@app.post("/api/auth/start")
async def auth_start(request: AuthStartRequest):
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == request.username).first()
        
        if not user or not user.credential_data:
            raise HTTPException(status_code=400, detail="Uživatel nenalezen nebo nemá registrované přihlašovací údaje")
        
        # Restore credential data from bytes
        credential_data = AttestedCredentialData(user.credential_data)
        
        # Create authentication options
        auth_data, state = server.authenticate_begin(
            credentials=[credential_data],
            user_verification="discouraged",
        )
        
        # Store challenge
        challenges[request.username] = state
        
        options = auth_data["publicKey"]
        
        # Challenge is already base64url encoded string from fido2 library
        challenge = options["challenge"] if isinstance(options["challenge"], str) else encode_bytes(options["challenge"])
        
        response = {
            "publicKey": {
                "challenge": challenge,
                "timeout": options.get("timeout", 60000),
                "rpId": rp.id,
                "allowCredentials": [
                    {
                        "type": "public-key",
                        "id": encode_bytes(credential_data.credential_id),
                    }
                ],
                "userVerification": "discouraged",
            }
        }
        
        return response
        
    finally:
        db.close()


@app.post("/api/auth/complete")
async def auth_complete(request: AuthCompleteRequest):
    db = SessionLocal()
    try:
        if request.username not in challenges:
            raise HTTPException(status_code=400, detail="Autentizace nebyla zahájena")
        
        state = challenges.pop(request.username)
        
        user = db.query(User).filter(User.username == request.username).first()
        if not user:
            raise HTTPException(status_code=400, detail="Uživatel nenalezen")
        
        # Restore credential data from bytes
        credential_data = AttestedCredentialData(user.credential_data)
        
        assertion = request.assertion
        
        credential_id = decode_bytes(assertion["credentialId"])
        client_data_json = decode_bytes(assertion["clientDataJSON"])
        authenticator_data = decode_bytes(assertion["authenticatorData"])
        signature = decode_bytes(assertion["signature"])
        
        # Create proper response objects
        assertion_response = AuthenticatorAssertionResponse(
            client_data=client_data_json,
            authenticator_data=authenticator_data,
            signature=signature,
        )
        
        authentication_response = AuthenticationResponse(
            raw_id=credential_id,
            response=assertion_response,
        )
        
        # Verify assertion
        server.authenticate_complete(
            state,
            credentials=[credential_data],
            response=authentication_response,
        )
        
        # Update sign count
        user.sign_count += 1
        db.commit()
        
        return {"status": "ok", "message": "Autentizace úspěšná!"}
        
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        db.close()


# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")
