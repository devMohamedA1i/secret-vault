# sys-secret-vault

Local password-derived (scrypt + HMAC-stream) encrypted key-value secret store with authenticated decryption. Written in Python for systems utilities, schedulers, and process management, it runs locally and its test suite is fully testable offline.

## Problem

Plaintext secret files leak everywhere. This vault derives a key from the password (per-vault salt), encrypts values with an HMAC counter keystream, and authenticates every blob before decrypting.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Demo vault round-trip:

```bash
sys-secret-vault --json
```

3. Python API:

```bash
python3 -c "from sys_secret_vault import SecretVault; v=SecretVault('v.db', 'pw'); v.set('k', 'secret'); print(v.get('k'))"
```

## Architecture

Salt persists in `vault_meta`; scrypt (n=16384, r=8, p=1) derives the key. Blobs are `nonce || tag || ciphertext` (base64) where tag = HMAC(key, domain‖nonce‖ciphertext) — wrong passwords fail authentication loudly.

## Usage

```python
from sys_secret_vault import SecretVault

with SecretVault("vault.db", password) as vault:
    vault.set("api_key", value)
    print(vault.get("api_key"))
```

CLI flags: `--vault PATH`, `--password-env VAR`, and `--json`. Password comes from the named env var.

## License

Apache-2.0. See [LICENSE](LICENSE).
