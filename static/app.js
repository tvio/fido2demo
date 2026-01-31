// Utility functions for base64url encoding/decoding
function base64urlEncode(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

function base64urlDecode(base64url) {
    let base64 = base64url
        .replace(/-/g, '+')
        .replace(/_/g, '/');
    
    // Add padding
    while (base64.length % 4) {
        base64 += '=';
    }
    
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

function showStatus(message, type) {
    const status = document.getElementById('status');
    status.textContent = message;
    status.className = 'status ' + type;
}

function setLoading(loading) {
    document.getElementById('registerBtn').disabled = loading;
    document.getElementById('authBtn').disabled = loading;
}

async function register() {
    const username = document.getElementById('username').value.trim();
    
    if (!username) {
        showStatus('Zadej prosím uživatelské jméno', 'error');
        return;
    }
    
    try {
        setLoading(true);
        showStatus('Zahajuji registraci...', 'info');
        
        // Step 1: Get registration options from server
        const startResponse = await fetch('/api/register/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });
        
        if (!startResponse.ok) {
            const error = await startResponse.json();
            throw new Error(error.detail || 'Chyba při zahájení registrace');
        }
        
        const options = await startResponse.json();
        
        // Convert base64url to ArrayBuffer
        options.publicKey.challenge = base64urlDecode(options.publicKey.challenge);
        options.publicKey.user.id = base64urlDecode(options.publicKey.user.id);
        
        showStatus('Dotkni se svého YubiKey...', 'info');
        
        // Step 2: Create credentials using WebAuthn API
        const credential = await navigator.credentials.create(options);
        
        showStatus('Dokončuji registraci...', 'info');
        
        // Step 3: Send credential to server
        const attestation = {
            id: base64urlEncode(credential.rawId),
            rawId: base64urlEncode(credential.rawId),
            clientDataJSON: base64urlEncode(credential.response.clientDataJSON),
            attestationObject: base64urlEncode(credential.response.attestationObject),
        };
        
        const completeResponse = await fetch('/api/register/complete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, attestation })
        });
        
        if (!completeResponse.ok) {
            const error = await completeResponse.json();
            throw new Error(error.detail || 'Chyba při dokončení registrace');
        }
        
        const result = await completeResponse.json();
        showStatus('✓ ' + result.message, 'success');
        
    } catch (error) {
        console.error('Registration error:', error);
        if (error.name === 'NotAllowedError') {
            showStatus('Registrace byla zrušena', 'error');
        } else {
            showStatus('Chyba: ' + error.message, 'error');
        }
    } finally {
        setLoading(false);
    }
}

async function authenticate() {
    const username = document.getElementById('username').value.trim();
    
    if (!username) {
        showStatus('Zadej prosím uživatelské jméno', 'error');
        return;
    }
    
    try {
        setLoading(true);
        showStatus('Zahajuji autentizaci...', 'info');
        
        // Step 1: Get authentication options from server
        const startResponse = await fetch('/api/auth/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });
        
        if (!startResponse.ok) {
            const error = await startResponse.json();
            throw new Error(error.detail || 'Chyba při zahájení autentizace');
        }
        
        const options = await startResponse.json();
        
        // Convert base64url to ArrayBuffer
        options.publicKey.challenge = base64urlDecode(options.publicKey.challenge);
        options.publicKey.allowCredentials = options.publicKey.allowCredentials.map(cred => ({
            ...cred,
            id: base64urlDecode(cred.id)
        }));
        
        showStatus('Dotkni se svého YubiKey...', 'info');
        
        // Step 2: Get assertion using WebAuthn API
        const assertion = await navigator.credentials.get(options);
        
        showStatus('Ověřuji...', 'info');
        
        // Step 3: Send assertion to server
        const assertionData = {
            credentialId: base64urlEncode(assertion.rawId),
            clientDataJSON: base64urlEncode(assertion.response.clientDataJSON),
            authenticatorData: base64urlEncode(assertion.response.authenticatorData),
            signature: base64urlEncode(assertion.response.signature),
        };
        
        const completeResponse = await fetch('/api/auth/complete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, assertion: assertionData })
        });
        
        if (!completeResponse.ok) {
            const error = await completeResponse.json();
            throw new Error(error.detail || 'Chyba při dokončení autentizace');
        }
        
        const result = await completeResponse.json();
        showStatus('✓ ' + result.message, 'success');
        
    } catch (error) {
        console.error('Authentication error:', error);
        if (error.name === 'NotAllowedError') {
            showStatus('Autentizace byla zrušena', 'error');
        } else {
            showStatus('Chyba: ' + error.message, 'error');
        }
    } finally {
        setLoading(false);
    }
}

// Check WebAuthn support
if (!window.PublicKeyCredential) {
    showStatus('Tvůj prohlížeč nepodporuje WebAuthn/FIDO2', 'error');
    document.getElementById('registerBtn').disabled = true;
    document.getElementById('authBtn').disabled = true;
}
