# Secure Cloud Backup and Recovery System

This project is an interactive web demo for a ransomware-resilient cloud backup system.
It now performs real client-side encryption in the browser and stores encrypted backup versions in a simulated cloud vault.

## What it demonstrates

- Load a sample file or choose a real file from your machine
- Encrypt the actual file bytes with a passphrase-derived AES key
- Store ciphertext, IV, salt, and hashes as cloud backup versions
- Simulate endpoint ransomware and optional cloud tampering
- Verify vault integrity with SHA-256 hashes
- Recover and download a clean decrypted copy

## Run locally

From this folder, start a simple local server and open `http://localhost:8000`.

Example:

```powershell
python -m http.server 8000
```

## Files

- `index.html` - real backup and recovery interface
- `styles.css` - visual design and responsive layout
- `app.js` - AES encryption, hashing, versioning, tamper simulation, and recovery logic
