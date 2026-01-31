# FIDO2 Demo s YubiKey

Jednoduchá webová aplikace pro testování FIDO2/WebAuthn autentizace s YubiKey.

## Požadavky

- Python 3.10+
- uv (rychlý Python package manager)
- Docker a Docker Compose
- YubiKey (nebo jiný FIDO2 autentikátor)
- Moderní prohlížeč (Chrome, Firefox, Edge)

## Instalace a spuštění

```bash
docker-compose up -d
uv sync
uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Otevři http://localhost:8000

---

## Architektura aplikace

```
PROHLÍŽEČ
  index.html (UI) --> app.js (logika) --> WebAuthn API (navigator.credentials)
                                              |
                                              | HTTP/JSON
                                              v
FASTAPI BACKEND (main.py)
  /api/register/start      - zahájení registrace
  /api/register/complete   - dokončení registrace  
  /api/auth/start          - zahájení autentizace
  /api/auth/complete       - dokončení autentizace
                                              |
                                              | fido2 knihovna
                                              v
  Fido2Server
    register_begin()       - generuje challenge pro registraci
    register_complete()    - ověří a uloží credential
    authenticate_begin()   - generuje challenge pro auth
    authenticate_complete()- ověří podpis
                                              |
                                              | SQLAlchemy
                                              v
POSTGRESQL (tabulka users)
  id              INT, PK
  user_id         BYTES, unique - WebAuthn user handle
  username        VARCHAR
  credential_data BYTES - AttestedCredentialData (obsahuje public key)
  sign_count      INT - počítadlo podpisů
```

---

## Dataflow: Registrace

### Krok za krokem:

1. **User** klikne na tlačítko "Registrovat"

2. **Browser (app.js)** volá `POST /api/register/start` s username

3. **Backend (register_start)**:
   - Vytvoří/najde uživatele v DB
   - Volá `server.register_begin()` - generuje challenge (32 random bytes)
   - Uloží state (obsahuje challenge) do in-memory dict `challenges`
   - Vrací JSON s PublicKeyCredentialCreationOptions

4. **Browser** volá `navigator.credentials.create(options)`
   - Prohlížeč komunikuje s YubiKey přes USB/NFC

5. **YubiKey**:
   - Čeká na dotyk uživatele
   - Generuje nový key pair (private + public key)
   - Podepíše challenge privátním klíčem
   - Vrací credential (id, rawId, clientDataJSON, attestationObject)

6. **Browser** volá `POST /api/register/complete` s attestation daty

7. **Backend (register_complete)**:
   - Načte state z `challenges` dict
   - Volá `server.register_complete()`:
     - Parsuje clientDataJSON
     - Ověřuje challenge (musí odpovídat)
     - Ověřuje origin (http://localhost:8000)
     - Parsuje attestationObject (CBOR formát)
     - Extrahuje AuthenticatorData s public key
   - Uloží `credential_data` do DB

---

## Dataflow: Autentizace

### Krok za krokem:

1. **User** klikne na tlačítko "Přihlásit"

2. **Browser (app.js)** volá `POST /api/auth/start` s username

3. **Backend (auth_start)**:
   - Najde uživatele v DB
   - Načte credential_data (obsahuje credential_id a public_key)
   - Volá `server.authenticate_begin()` - generuje nový challenge
   - Uloží state do `challenges` dict
   - Vrací JSON s PublicKeyCredentialRequestOptions + allowCredentials

4. **Browser** volá `navigator.credentials.get(options)`

5. **YubiKey**:
   - Čeká na dotyk uživatele
   - Najde credential podle credential_id
   - Podepíše challenge privátním klíčem
   - Vrací assertion (authenticatorData, signature, clientDataJSON)

6. **Browser** volá `POST /api/auth/complete` s assertion daty

7. **Backend (auth_complete)**:
   - Načte state a credential_data
   - Volá `server.authenticate_complete()`:
     - Ověřuje challenge a origin
     - Ověřuje podpis pomocí uloženého public key
     - Kontroluje sign_count
   - Aktualizuje sign_count v DB

---

## Bezpečnostní mechanismy

### Challenge-Response
- Server generuje náhodný challenge (32 bytes)
- YubiKey podepíše challenge privátním klíčem
- Server ověří podpis pomocí public key
- Zabraňuje replay útokům - každý challenge je unikátní

### Origin Binding
- Server ověřuje origin v clientDataJSON
- Credential nelze použít na jiné doméně
- Ochrana proti phishingu

### Sign Count
- Počítadlo se inkrementuje při každé autentizaci
- Detekce klonování - pokud přijde nižší count = varování

### Resident vs Non-Resident Keys

**Non-Resident (server-side)**:
- credential_id = zašifrovaný privátní klíč
- YubiKey dešifruje credential_id pomocí master secret
- Neomezený počet credentials
- Server musí poslat credential_id při přihlášení

**Resident (discoverable)**:
- Privátní klíč uložen přímo v paměti YubiKey
- Omezený počet (~25 slotů)
- Passwordless login možný
- Viditelné v `ykman fido credentials list`

---

## Detailní popis funkcí

### register_start() - main.py

```python
# 1. Kontrola existence uživatele
existing_user = db.query(User).filter(User.username == request.username).first()

# 2. Vytvoření WebAuthn user entity
user = PublicKeyCredentialUserEntity(
    id=existing_user.user_id,
    name=request.username,
    display_name=request.username,
)

# 3. Generování challenge a options
registration_data, state = server.register_begin(
    user,
    credentials=[],
    user_verification="discouraged",
)

# 4. Uložení state pro pozdější ověření
challenges[request.username] = state

# 5. Vrácení options pro frontend
return {"publicKey": {...}}
```

### register_complete() - main.py

```python
# 1. Načtení uloženého state
state = challenges.pop(request.username)

# 2. Dekódování attestation dat z base64url
client_data_json = decode_bytes(attestation["clientDataJSON"])
attestation_object = decode_bytes(attestation["attestationObject"])

# 3. Vytvoření response objektů
attestation_response = AuthenticatorAttestationResponse(...)
registration_response = RegistrationResponse(...)

# 4. Ověření a extrakce credential dat
auth_data = server.register_complete(state, registration_response)

# 5. Uložení do DB
user.credential_data = bytes(auth_data.credential_data)
```

### auth_start() - main.py

```python
# 1. Načtení uživatele a jeho credentials
user = db.query(User).filter(User.username == request.username).first()
credential_data = AttestedCredentialData(user.credential_data)

# 2. Generování challenge
auth_data, state = server.authenticate_begin(
    credentials=[credential_data],
    user_verification="discouraged",
)

# 3. Uložení state
challenges[request.username] = state

# 4. Vrácení options včetně allowCredentials
return {"publicKey": {..., "allowCredentials": [...]}}
```

### auth_complete() - main.py

```python
# 1. Načtení state a credentials
state = challenges.pop(request.username)
credential_data = AttestedCredentialData(user.credential_data)

# 2. Dekódování assertion dat
assertion_response = AuthenticatorAssertionResponse(...)
authentication_response = AuthenticationResponse(...)

# 3. Ověření podpisu
server.authenticate_complete(
    state,
    credentials=[credential_data],
    response=authentication_response,
)

# 4. Aktualizace sign count
user.sign_count += 1
```

---

## Struktura projektu

```
fido2/
├── app/
│   ├── __init__.py
│   └── main.py              # FastAPI backend, FIDO2 logika
├── static/
│   ├── index.html           # Frontend UI
│   └── app.js               # WebAuthn JavaScript klient
├── docker-compose.yml       # PostgreSQL kontejner
├── pyproject.toml           # Python závislosti (uv)
└── README.md                # Tento soubor
```

## API Endpoints

| Endpoint | Metoda | Popis |
|----------|--------|-------|
| / | GET | Servíruje index.html |
| /api/register/start | POST | Zahájení registrace |
| /api/register/complete | POST | Dokončení registrace |
| /api/auth/start | POST | Zahájení autentizace |
| /api/auth/complete | POST | Ověření podpisu |

## Použité knihovny

- **fido2** - Python FIDO2/WebAuthn server
- **FastAPI** - Web framework
- **SQLAlchemy** - ORM
- **uvicorn** - ASGI server
