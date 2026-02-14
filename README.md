# keychain-store

Reusable macOS Keychain secret storage with biometric-gated reads and an auth reuse window.

## Features

- Store, read, read-many, and delete generic password secrets.
- Reads require biometrics (`LocalAuthentication`).
- Biometric auth reuse window (default 60s, capped at 300s).
- `ThisDeviceOnly` keychain accessibility for stored items.
- Python API backed by a compiled Swift helper.

## Install

```bash
pip install -e /Users/jeffharris/code/keychain-store
```

## Usage

```python
from keychain_store import set_secret, get_secret, get_many_secrets, delete_secret

set_secret(service="com.example.app", account="api_key", secret="secret-value")

value = get_secret(
    service="com.example.app",
    account="api_key",
    reason="Authenticate to access app credentials",
    reuse_seconds=60,
)

bundle = get_many_secrets(
    service="com.example.app",
    accounts=["client_id", "client_secret"],
    reason="Authenticate to access app credentials",
    reuse_seconds=60,
)

delete_secret(service="com.example.app", account="api_key")
```

## Notes

- macOS only.
- Requires `swiftc` (Xcode Command Line Tools).
- By default, helper artifacts are cached under `~/Library/Caches/keychain-store/`.
- Optional env overrides:
  - `KEYCHAIN_STORE_CACHE_DIR`
  - `KEYCHAIN_STORE_HELPER_BINARY`
